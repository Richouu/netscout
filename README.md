# NetScout

Scanner réseau graphique pour Linux et Windows, équivalent libre d'Advanced IP Scanner. Il trouve les appareils d'un réseau local avec leur nom, leur adresse MAC, leur fabricant, leur système et leurs services ouverts, sans droits administrateur.

Version actuelle : **0.3.1**. Licence : GPL-3.0-or-later. Historique des versions : [`CHANGELOG.md`](CHANGELOG.md) (aussi affiché dans Aide › Nouveautés).

## Fonctions

- Plages `192.168.1.0/24`, `192.168.1.1-254`, IP isolées ; scans récents et relance depuis l'historique.
- Noms par DNS inverse, mDNS et NetBIOS ; détection des services et du système (colonne « Système »).
- Panneau de détails, menu du clic droit, actions (SSH, RDP, VNC, partages SMB, Wake-on-LAN, ping continu, traceroute).
- Reconnaissance des NAS Synology, Ugreen et QNAP avec lien vers leur interface.
- Favoris, historique avec comparaison, exports, réglages, zoom (Ctrl + / Ctrl - / Ctrl 0).
- Mode ARP optionnel via un petit programme privilégié (Linux).

## Installation

### Arch Linux / CachyOS

```bash
cd packaging/arch
makepkg -si
```

Le script `netscout.install` accorde automatiquement la capacité `cap_net_raw` au programme `netscout-arp-helper` (installé dans `/usr/lib/netscout/`).

### Fedora

Paquet RPM construit depuis `packaging/fedora/netscout.spec` (testé sur Fedora 44) :

```bash
sudo dnf install ./netscout-<version>-1.fc44.x86_64.rpm
```

Le helper ARP est installé dans `/usr/libexec/netscout/` avec sa capacité.

### Windows 10 et 11 (64 bits)

- **Installateur** (`netscout-<version>-windows-x64-setup.exe`) : choisir « Installer NetScout sur cet ordinateur » (menu Démarrer, sans droits administrateur) ou « Version portable ». Options silencieuses : `/PORTABLE`, `/DIR=...`.
- **Archive .zip** : version portable, à décompresser puis double-cliquer sur `netscout.exe`.
- NetScout n'est pas signé : au premier lancement, cliquer sur « Informations complémentaires » puis « Exécuter quand même ».

### Depuis les sources

```bash
cargo build --release -p netscout-gui -p netscout-cli -p netscout-arp-helper
./target/release/netscout          # interface
./target/release/netscout-cli      # ligne de commande
```

## Configuration

| Élément | Linux | Windows |
|---|---|---|
| Réglages, favoris | `~/.config/netscout` (`$XDG_CONFIG_HOME`) | `%APPDATA%\netscout` |
| Historique, données | `~/.local/share/netscout` (`$XDG_DATA_HOME`) | `%APPDATA%\netscout` |
| Table des fabricants complémentaire | `~/.local/share/netscout/oui.csv` | — |

**Mode portable** : un fichier `portable.txt` à côté de l'exécutable suffit ; réglages, favoris et historique sont alors enregistrés dans le sous-dossier `donnees/`. Aide › À propos indique l'emplacement utilisé.

**Mode ARP (Linux)** : le balayage ARP est plus fiable que le ping mais exige `CAP_NET_RAW`. Les paquets Arch et Fedora l'accordent d'eux-mêmes. Pour une compilation locale, lancer :

```bash
sudo setcap cap_net_raw+ep ./target/release/netscout-arp-helper
```

Sans cette capacité, NetScout se rabat silencieusement sur ICMP/TCP et la table des voisins. Les réglages permettent de désactiver l'ARP, la détection des noms et celle du système.

## Ligne de commande

```bash
netscout-cli                          # réseau de l'interface active
netscout-cli 192.168.1.0/24 --json
netscout-cli --interfaces
```

Options principales : `--json`, `--timeout-ms`, `--concurrency`, `--ports`, `--services`, `--no-services`, `--no-names`, `--no-arp`, `--no-icmp`, `--no-os`, `--all` (inclut les hôtes hors ligne), `--yes` (au-delà de 65 536 adresses). Détail : `netscout-cli --help`.

## Raccourcis

Ctrl+R scanner · Échap arrêter · Ctrl+F rechercher · Ctrl+E exporter · Ctrl+O importer une liste d'adresses · Ctrl+H historique · Ctrl+D favori.

## Développement

Workspace de quatre crates dans `crates/` : `netscout-core` (logique réseau, sans GUI), `netscout-cli`, `netscout-gui` (Slint) et `netscout-arp-helper` (seul binaire privilégié).

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Construire les paquets

- Source : `packaging/source-tarball.sh` (archive des sources et des dépendances vendorisées).
- Arch / Fedora : `makepkg` dans `packaging/arch` ; `rpmbuild -ba packaging/fedora/netscout.spec` (dans un conteneur `fedora:44` pour ne pas dépendre de l'hôte).
- Windows : `packaging/windows/build-windows.sh [--installer]` produit `dist/netscout-<version>-windows-x64.zip` et, avec `--installer`, le `-setup.exe` (Inno Setup sous Wine ; variables `ISCC` et `WINEPREFIX`). Prérequis : cible `x86_64-pc-windows-gnu`, `mingw-w64-gcc`, `python3`.
- Pour tester sans toucher à ses données : lancer l'application avec `XDG_CONFIG_HOME` et `XDG_DATA_HOME` pointant vers des dossiers jetables.

Une nouvelle version se déclare dans `Cargo.toml`, `CHANGELOG.md`, `packaging/arch/PKGBUILD`, `packaging/fedora/netscout.spec` (et son `%changelog`), le fichier `metainfo.xml` et `packaging/windows/`.
