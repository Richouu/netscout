# What's new in NetScout

This file is shown as is in "What's new": one "##" heading per version, then one "-"
line per change. French version: CHANGELOG.fr.md.

## 0.9.2 — December 24, 2026

- Diagnostics: outage duration is now measured up to the device's first reply after the outage. Previously, a 5-second outage could appear as "1.0 s".
- Client network: the dialog explains why you might want to name a network.
- PDF reports: headings and table headers no longer appear on their own at the bottom of a page.
- Network reports in English: the suggested file name now includes the full date.
- Windows: the message about a possible firewall alert when creating a report is no longer clipped in a small window.
- Windows: installation and uninstallation remove only NetScout's firewall rules, even if another program uses a rule with the same name.
- Arch Linux: the package includes a list of its components' licenses.

## 0.9.1 — December 23, 2026

- PDF report: in the device list, a name, manufacturer, services or system that is too long now continues on the next line instead of being cut off.
- CSV exports of the table and the network report: Excel now recognizes accented letters. Importing a list also accepts a text file saved as "UTF-8 with BOM".
- Small screens: in a dialog, Esc and Tab always respond, even when the selected field has scrolled out of view. Before, Esc no longer closed the dialog and Tab moved to the window behind it.
- Touchscreen: in the monitoring log, the list of outages and the results of a port scan, the first finger swipe after using the mouse now scrolls the list.
- A speed such as "1 Gbit/s" is no longer split at the end of a line.
- Windows: the NetScout icon is sharper in the window title and in the taskbar.
- Windows: the firewall may prompt during a DHCP server search, including when creating a network report. NetScout now warns you before the search. When run with administrator rights, the installer adds a rule that lets NetScout receive DHCP replies on Private and Domain networks. The rule does not apply to Public networks or to `netscout-cli`, so the prompt may still appear the first time you search for DHCP servers. The rule is removed on uninstall.

## 0.9.0 — December 23, 2026

- New interface: a sidebar on the left replaces the menus. It holds the tools, import, export, the network report and the settings. When the window is too short to show separate entries, "Import / Export" groups list import, table export and the network report. In a narrow window, only the icons remain, and their names appear when you point at them. F10 moves keyboard focus to the sidebar. On Windows, pressing Alt by itself no longer opens a menu.
- Windows Server: NetScout now starts without the "Wireless LAN Service" feature. If `wlanapi.dll` was missing, versions 0.6.0 through 0.8.0 failed to start, both in the GUI and on the command line. Without this feature, NetScout doesn't show the Wi-Fi network name or signal strength. This startup issue did not affect Windows 10 or 11.
- Windows Server 2016: NetScout can now detect a device that doesn't respond to ping or ARP but returns a connection refusal on a scanned port.
- New versions: NetScout now tells you when a newer version is available. You can turn this off in Settings › New versions.
- Confirmation for sensitive actions: NetScout asks before clearing the history, forgetting a network, removing a favorite that has a name or a note, or restarting or shutting down a device.
- Small screens: the window opens within the available screen area, and the table headings stay above their columns when you scroll right. In a narrow window, device details replace the table. Press Esc to return to the table.
- Esc closes the open dialog without stopping the scan. In Settings, Monitoring and Client network, NetScout asks what to do with unsaved changes. Before, clicking outside the dialog lost them.
- Table from the keyboard: Tab reaches it, the arrow keys choose a device, Enter opens its details and Esc closes them.
- "All", "Online" and "Favorites" replace the "Online only" and "Favorites only" checkboxes. When the table is empty, NetScout says why and what to do.
- Device details: the most useful actions are at the top, and all the others are under "More".
- Table: for an unnamed device, NetScout shows the detected NAS system name or "Printer" in gray, when applicable. This hint is not included in exports or saved names. "Linux, macOS or mobile (likely)" is shortened to "Linux, macOS, mobile?" there; the details and exports keep the full text.
- Settings: technical settings (probes, ports, ARP, Wake-on-LAN, printers) are folded under "Advanced", at the bottom of the window.
- The monitoring status is now a real button, examples in empty fields start with "e.g.", and the main button in "DHCP servers" is "Search".

## 0.8.0 — December 14, 2026

- NetScout is now available in English and French. The installer asks for the language, and Tools › Settings › Language switches between System language, Français and English right away. With "System language", NetScout uses French on a French system and English otherwise.
- Command line: `netscout-cli` uses the same language as NetScout. `--lang en` or `--lang fr` chooses it for one command; `--help` is translated too. Watch modes can be written in English (`fast`, `normal`, `low-traffic`, `custom`) or in French as before, and `debit receive` and `debit send` work like `debit recevoir` and `debit envoyer`.
- Text output and network reports follow the selected language. Dates in English show the month in letters, for example "14 Dec 2026 10:30". Device-list and diagnostics CSV headers remain unchanged, as do JSON keys and exit codes; the time column of the diagnostics CSV keeps its format. Some device-list values are translated, such as the status ("Online" for "En ligne") and the detection ("ARP only" for "ARP seul"), and the network report CSV also has translated headers. For a stable device list in scripts, use `netscout-cli --json`. For a report CSV in a predictable language, set `--lang en` or `--lang fr` when generating it.
- Monitoring: when another device takes over the IP address of a device that left, the follow-up probe now tells them apart by their MAC address. The old device is no longer kept online by the new one's replies, and no longer comes back when the new one returns.
- Monitoring: with ARP scanning off (`--no-arp`, ARP turned off in the settings, or Linux without the ARP helper), a new device could briefly appear offline after reusing an IP address that another device had just stopped using. This happened when the new device did not answer ping. NetScout now keeps the new device online in this case if the operating system reports a MAC address different from the previous device's.

## 0.7.1 — December 13, 2026

- Monitoring: a device that leaves is marked "Offline" closer to the delay you set. On our test network, with the delay set to 10 s, NetScout reported the device offline after 10 to 11 s without a reply, instead of 15 to 22 s before.
- Monitoring: when a scan finds that another device has taken over the IP address of a device that left, the new device's replies no longer keep the old one online. The old device is marked "Offline" after the delay you set.
- Command line: `--report` refuses, before the scan starts, a file whose extension is not .pdf, .html, .htm or .csv. Before, `report.txt` received a PDF. Without an extension, the report is still a PDF.
- Windows: if the NetScout window cannot start, a dialog box reports the error and gives the path to `crash.log` if the error could be saved there. Before, nothing appeared and double-clicking seemed to do nothing.

## 0.7.0 — December 7, 2026

- Monitoring: the delay before "offline" is set in seconds, 10 s by default (from 10 s to 24 h). The follow-up probe runs every 5 s and marks a device offline after two probes without a reply. The first time 0.7.0 opens, a delay set to 5 minutes becomes 10 s, even if it was chosen by hand, and a follow-up probe set to 10 s becomes 5 s. Any other value is kept. A device that leaves and comes back within 2 minutes counts as a short outage.
- "Offline" in red for a known device that stops replying (left during monitoring, missing favorite): in the list, even with "Online only", in the device details, the log, notifications, exports and the command line. An address without a device is shown as "Available", in gray.
- Network report (File › Network report…, "Report…" button in monitoring, `netscout-cli --report` and `netscout-cli watch --report`) as PDF, HTML or CSV: a summary in plain words, network details and second DHCP server, changes, timeline of connections and disconnections, unstable devices (outages, time offline, packet loss and response time) with the criterion, address conflicts, online devices and available addresses. It reads the log, so it also works while monitoring runs as a background task. It replaces the client PDF report.
- The "unstable device" alert gives the packet loss and response time measured by the follow-up probe.
- A "Monitoring active" (or "background task") or "Monitoring stopped" badge is always visible in the window, and the window title shows it too. Clicking it opens monitoring.
- Settings: the blue progress bar can go at the bottom of the window, above the status bar (at the top by default).
- Fix: closing NetScout during monitoring no longer causes an error.

## 0.6.1 — December 3, 2026

- Faster scans on the local network with ARP mode (Linux): when the ARP sweep is confident enough, NetScout treats addresses that did not reply as empty without waiting for ping or TCP. It makes at least three rounds and measures how many requests are lost; on a link that loses some, it adds rounds, up to eight. If it is still unsure, ping and TCP decide as before, so the gain only applies on a network without loss. On our test network, a /24 went from 7 to 3 s and a /22 from 28 to 6 s, and the same devices were found as in 0.6.0. Behind a router, without ARP mode or on Windows, nothing changes.
- Network monitoring: the window is simpler. Each setting keeps one short line, and the full explanation opens with the "?" button next to its title.

## 0.6.0 — December 2, 2026

- Network details below the header: gateway, DNS, DHCP server (or static address), link speed, and for Wi-Fi the network name and signal strength. The public IP can be shown as an option (Settings, off by default: it is a query to OpenDNS, over the internet).
- Scan › DHCP servers…: NetScout asks once who hands out addresses, without accepting an offer or taking a lease. If more than one server replies, an alert is shown (a second router plugged in by mistake, for example). The dialog says what is sent.
- Address conflicts: when two devices reply for the same IP during the ARP sweep, a red box reports it in the device details.
- Scan › Available IP addresses…: the addresses of the scanned range that did not reply, ready to copy, to choose a static IP. An "available" address may belong to a device that is turned off, and an address in the DHCP range may be handed out later.
- Web page title of devices ("TP-Link Archer C6", "HP LaserJet"): it names devices that have no name. HTTP and HTTPS, certificate not checked, no credentials. "Web titles" setting.
- Port scan of a device (Tools, or "Scan ports…" from a device): ports 1 to 1024 or a list, one device at a time. The command line refuses 0.0.0.0, broadcast, multicast, and an address outside the local network without `--outside-lan`.
- Printers: ink or toner level and page count, read over SNMP in read-only mode. Community "public" by default, can be changed in the settings.
- Scan › Client network…: give the network a name ("Smith & Co office"). NetScout recognizes it on the next visit by the MAC address of its gateway, with its favorites.
- File › Client PDF report…: a report with the client's name, in the style of ScanDisk, with the changes since the last visit and the list of devices. Limitation: the PDF uses the standard Helvetica font (Windows-1252 character set), so a character outside that set, such as an ideogram or an emoji in a name, is written as "?".
- Scan › Network shares…: the disk shares of all the servers and NAS devices found by the scan, ready to copy for an inventory, with "Analyze with ScanDisk". The "ScanDisk" button is also in the shares of a device's details.
- Tools › Speed test…: the real throughput between two PCs on the local network, in both directions. The receiving PC only waits when asked, with a 6-digit code, and stops by itself. The Windows installer (with administrator rights) opens the firewall for NetScout on private networks only.
- Command line: `--network`, `--public-ip`, `--dhcp`, `--free`, `--no-titles`, `--pdf`, and the `ports`, `printer`, `shares`, `scandisk` and `debit` commands.

## 0.5.1 — December 2, 2026

- Monitoring: durations are typed in plain words, in seconds, minutes or hours ("90", "2 min 30", "1 h"), for the custom interval, the delay before "disconnected", the short outage window and the follow-up probe. The value understood is shown next to it ("that is 2 min 30 s").
- Follow-up probe: the traffic shown also counts the ARP request sent to each device that ignores ping, and this computer is no longer probed.
- Device diagnostics: a first lost ping no longer switches to TCP for good. NetScout switches after 3 pings lost in a row, and goes back to ping as soon as the device replies to it.
- Dialog boxes take the keyboard when they open: the diagnostics address can be typed right away, and keys no longer go to the input field of the main window.
- On a small screen (1024 × 768), the window opens at a size that fits, instead of going past the right and bottom edges.
- After an update, this message lists all the changes since the version used until then, not only the latest one.
- If NetScout crashes, a report is written to crash.log, in the data folder.
- Linux packages: the window did not open under X11 without libxkbcommon-x11, libx11, libxcursor, libxi and libxrandr, which are now installed with NetScout.
- Fixed singular forms in French device and probe counts.

## 0.5.0 — December 1, 2026

- Unstable devices: monitoring detects short outages, when a present device stops replying to both ping and ARP, then comes back within 2 minutes. By default, 3 short outages in 10 minutes (adjustable) trigger an "unstable" event in the log and a notification. A missed ping alone does not count if the device still responds to ARP.
- Follow-up probe of present devices every 10 seconds (adjustable from 5 to 60); the window shows the traffic it represents. Unchecking detection turns it off.
- Device diagnostics (right-click, details panel or Tools › Device diagnostics…): one probe every 0.5 to 10 seconds, latency and packet loss chart, availability, minimum, average and maximum latency, list of outages with their time, duration and lost probes, CSV export.
- Command line: netscout-cli monitor <ip> for the same diagnostics, with a summary of outages; netscout-cli watch accepts --unstable, --unstable-window, --followup and --no-instability.

## 0.4.0 — December 1, 2026

- Network monitoring (Scan › Network monitoring…): NetScout scans the network again at regular intervals and logs each device that joins, leaves or changes IP address.
- Four rates to choose from: Fast (every 10 seconds), Normal (every minute, recommended), Low traffic (every 5 minutes) or Custom. The first scan takes an inventory, without notifications.
- Adjustable delay before "disconnected" (5 minutes by default): a phone in sleep mode is no longer reported as leaving and coming back.
- Desktop notification for each event, a single grouped notification above three; as options, only for devices never seen before, and an alert sound.
- Background task: monitoring can continue with NetScout closed and resume each time you sign in. Unchecking it stops and removes it.
- Command line: netscout-cli watch, with --journal to read the log again and --background on, off or status.
- Scan fix on Linux: when the computer was under heavy load, addresses without a device could appear "online" (ICMP detection). Only a real ping reply counts now.

## 0.3.1 — November 13, 2026

- Windows: the installer offers two installation types, "Install NetScout on this computer" or "Portable version". The portable version goes in a self-contained folder (on the Desktop by default, can be changed): no shortcut, no uninstaller, nothing registered in Windows.
- Portable mode: a portable.txt file next to netscout.exe is enough for settings, favorites and history to be saved in the "donnees" subfolder. The .zip archive is now portable in the same way.
- Help › About shows where settings are saved and whether NetScout is the portable version.

## 0.3.0 — November 10, 2026

- Redesigned interface: header with the range and the Scan button, table in a card, colored status badges, icons, details panel in sections. The table adapts to the width of the window.
- Right-click on a device: a full menu, the same on Linux and Windows (details, all actions, favorite, copy the IP, MAC, name, link or all the information).
- Zoom control at the bottom right: - and + buttons, and a list of levels when you click the percentage.
- Synology, Ugreen and QNAP NAS devices: recognized by their MAC address, with a direct link to their interface (DSM, UGOS, QTS) in the details panel and the right-click menu. Ports 5000, 5001, 9443 and 9999 are added to the services checked.
- "Copy all" button in the details panel.

## 0.2.0 — November 10, 2026

- Interface zoom: View › Zoom in (Ctrl + +), Zoom out (Ctrl + -) and Normal size (Ctrl + 0). The level is kept from one session to the next.
- Recent scans: "Recent" button next to the range and Scan › Recent scans menu, to run a range again in one click.
- Scan history: "Run again" button on each saved scan.
- Help menu, with these release notes and "About NetScout". The release notes appear by themselves once after an update.
- Windows: the window no longer stays black when you open it again after minimizing it.

## 0.1.0-3 — November 9, 2026

- Detection of the hosts' operating system: "System" column (Windows version, Linux distribution, Apple device…), with the clue that revealed it in the details panel.
- Detection can be turned off in Tools › Settings, or with the --no-os option of netscout-cli.

## 0.1.0 for Windows — November 6, 2026

- Windows 10 and 11 version: portable archive and installer.

## 0.1.0-2 — November 5, 2026

- Redesigned window icon and logo; vendor "Unknown" instead of "Random MAC".

## 0.1.0 — November 5, 2026

- First version: scan of IPv4 ranges with ping, TCP fallback and neighbor table.
- Host names (DNS, mDNS, NetBIOS), vendors and open services.
- Details panel and actions: browser, SSH, SMB shares, remote desktop, Wake-on-LAN, ping and traceroute.
- Favorites, scan history with new and missing devices, CSV, JSON and HTML exports.
- ARP mode to find devices that do not reply to ping.
- Packages for CachyOS (Arch) and Fedora.
