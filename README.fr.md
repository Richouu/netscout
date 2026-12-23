# NetScout

[English](README.md) · Français

Scanner réseau graphique pour Linux et Windows, équivalent libre d'Advanced IP Scanner. Il trouve les appareils d'un réseau local avec leur nom, leur adresse MAC, leur fabricant, leur système et leurs services ouverts, sans droits administrateur.

Version actuelle : **0.9.2**. Licence : GPL-3.0-or-later (OFL-1.1 pour les polices, MIT pour les icônes). Historique : [`CHANGELOG.fr.md`](CHANGELOG.fr.md), également affiché dans NetScout, sous « Nouveautés ».

**Qui est connecté à mon réseau ?**

![Fenêtre de NetScout : la liste des appareils en ligne avec leur adresse IP, leur nom et leur fabricant. À droite, la fiche d'un NAS ouverte, avec le lien vers son interface.](docs/images/appareils-fr.png)

[Télécharger](https://github.com/Richouu/netscout/releases) · [Installation](#installation)

## Fonctions

- Plages `192.168.1.0/24`, `192.168.1.1-254` ou IP isolées, séparées par des virgules ; scans récents et relance depuis l'historique.
- Noms par DNS inverse, mDNS et NetBIOS ; détection des services ouverts et du système (colonne « Système »).
- Fiche de chaque appareil et menu du clic droit : selon l'appareil, SSH, RDP, VNC, partages SMB, Wake-on-LAN, ping continu et traceroute. Dans la fiche, les actions qui ne sont pas affichées en haut se trouvent sous « Autres ».
- NAS Synology, Ugreen et QNAP reconnus, avec lien vers leur interface (DSM, UGOS, QTS).
- Favoris, historique avec comparaison entre deux scans, exports (CSV, JSON, HTML, import d'une liste d'adresses), réglages, zoom (Ctrl +, Ctrl -, Ctrl 0).
- Mode ARP optionnel sous Linux, par un petit programme privilégié séparé.
- Surveillance du réseau : journal des arrivées, départs et changements d'IP, notifications du bureau, et en option une tâche de fond qui continue NetScout fermé. Un appareil qui ne répond plus depuis 10 s (réglable) passe « Hors-ligne », en rouge ; une pastille dit si la surveillance tourne.
- Appareils instables : la surveillance signale un appareil qui fait des micro-coupures (3 en 10 minutes par défaut).
- Diagnostic d'un appareil (clic droit, fiche ou barre de gauche) : une sonde toutes les 0,5 à 10 s, graphique de latence et de pertes, liste des coupures, disponibilité, export CSV.
- Fiche du réseau (passerelle, DNS, serveur DHCP, débit du lien, Wi-Fi ; IP publique en option), recherche des serveurs DHCP sans prendre de bail, alerte de conflit d'adresses, adresses libres de la plage.
- Titre de la page web des appareils, scan de ports d'un appareil, encre et compteur des imprimantes par SNMP (lecture seule).
- Carnet des réseaux des clients, reconnus par la MAC de leur passerelle, et rapport de réseau (PDF, HTML ou CSV) au nom du client : résumé, fiche du réseau et second serveur DHCP, nouveautés depuis la dernière visite, bilan de la surveillance (chronologie, appareils instables, hors-ligne), conflits et adresses libres (police standard du PDF : les idéogrammes et les emoji y deviennent « ? »).
- Partages du réseau : inventaire des partages disque des serveurs et NAS, « Analyser avec ScanDisk » (`\\serveur\partage` sous Windows ; sous Linux, le montage existant, sinon `gio mount`).
- Test de débit entre deux PC du réseau local, dans les deux sens, à la demande et protégé par un code à 6 chiffres.

La barre de gauche remplace les menus du haut et donne accès aux outils et aux réglages. Quand la fenêtre manque de hauteur, l'import d'une liste, l'export du tableau et le rapport de réseau sont regroupés sous « Importer / Exporter ».

NetScout est en français et en anglais : la fenêtre, la ligne de commande et les rapports de réseau. L'installateur demande la langue, et Réglages › Langue la change à tout moment, tout de suite (Langue du système, Français ou English). Avec « Langue du système », NetScout est en français sur un système en français, en anglais sinon.

## En images

**Être prévenu quand un appareil arrive ou disparaît**

![Surveillance du réseau en cours. Le journal montre une caméra hors-ligne en rouge et l'arrivée d'une tablette en vert.](docs/images/surveillance-fr.png)

**Repérer les coupures de connexion**

![Diagnostic d'un appareil en thème sombre : graphique de latence avec deux groupes de sondes perdues en rouge. La liste indique l'heure de début et la durée de chaque coupure.](docs/images/diagnostic-fr.png)

**Ouvrir un dossier partagé**

![Partages du réseau : les dossiers partagés par un NAS, un PC et un serveur, chacun avec les boutons « Ouvrir » et « Analyser avec ScanDisk ».](docs/images/partages-fr.png)

## Installation

Les paquets sont sur la page [Releases](https://github.com/Richouu/netscout/releases). Téléchargez celui de votre système, puis installez-le.

Sous Linux, ouvrez le terminal dans le dossier du téléchargement (souvent `cd ~/Téléchargements`), ou donnez le chemin complet du fichier dans la commande.

### Arch Linux / CachyOS

```bash
sudo pacman -U netscout-0.9.2-1-x86_64.pkg.tar.zst
```

pacman installe aussi les dépendances manquantes. Pour désinstaller : `sudo pacman -R netscout`.

Le paquet accorde `cap_net_raw` à `netscout-arp-helper`, installé dans `/usr/lib/netscout/` : c'est lui qui permet le mode ARP. Il contient aussi `/usr/bin/netscout`, `/usr/bin/netscout-cli`, le lanceur, l'icône, le metainfo et les licences.

### Fedora

```bash
sudo dnf install ./netscout-0.9.2-1.fc44.x86_64.rpm
```

Testé sous Fedora 44. Le helper ARP va dans `/usr/libexec/netscout/`, avec sa capacité. Pour désinstaller : `sudo dnf remove netscout`.

### Windows (64 bits)

Versions prises en charge : Windows 10 et 11, et Windows Server 2016, 2019, 2022 et 2025 avec Expérience utilisateur (Desktop Experience).

- **Installateur** `netscout-0.9.2-windows-x64-setup.exe` : il demande d'abord la langue (anglais ou français), puis propose « Installer NetScout sur cet ordinateur » (menu Démarrer, sans droits administrateur) ou « Version portable ». NetScout s'ouvre dans la langue choisie ici. En ligne de commande, `/PORTABLE` choisit la version portable, `/DIR="dossier"` le dossier et `/LANG=french` ou `/LANG=english` la langue ; `/SILENT` installe sans l'assistant, par exemple `/SILENT /PORTABLE /LANG=french /DIR="C:\NetScout"`. Avec les droits administrateur, l'installateur ajoute deux règles de pare-feu réservées à `netscout.exe`, retirées à la désinstallation. Sur les réseaux classés Privé, la règle « NetScout - test de debit » permet de recevoir une connexion de test (TCP 47123). Sur les réseaux classés Privé ou Domaine, la règle « NetScout - recherche DHCP » permet de recevoir les réponses DHCP (du port UDP 67 au port UDP 68). Quand aucune de ces règles ne couvre l'action, le pare-feu Windows peut vous demander une autorisation. Cela peut arriver avec la version portable, après une installation sans droits administrateur, sur un réseau classé Public ou avec `netscout-cli`. La création d'un rapport de réseau lance aussi une recherche DHCP.
- **Archive .zip** : version portable, à décompresser puis lancer `netscout.exe`.
- Sous Windows Server, le « Service de réseau local sans fil » n'est pas nécessaire pour lancer NetScout. Sans cette fonctionnalité, le nom du réseau Wi-Fi et la force du signal ne sont pas affichés.
- NetScout n'est pas signé numériquement : au premier lancement, Windows peut afficher « Windows a protégé votre ordinateur ». Ne continuer que si le fichier vient de la page des versions de ce dépôt et que son SHA-256 correspond à `SHA256SUMS` (voir plus bas ; pour le .zip, vérifier l'archive avant de la décompresser) : cliquer sur « Informations complémentaires » puis « Exécuter quand même ».

### Vérifier le téléchargement (facultatif)

Téléchargez aussi `SHA256SUMS`, dans le même dossier que le paquet.

- **Linux** : `sha256sum -c --ignore-missing SHA256SUMS`. Le fichier téléchargé doit être marqué `OK`.
- **Windows**, dans PowerShell, depuis le dossier du téléchargement : `Get-FileHash -Algorithm SHA256 .\nom-du-fichier`. Le résultat doit être identique à la ligne de ce fichier dans `SHA256SUMS` (les majuscules ne comptent pas).

## Configuration

| Élément | Linux | Windows |
|---|---|---|
| Réglages `settings.toml` | `$XDG_CONFIG_HOME/netscout`, sinon `~/.config/netscout` | `%APPDATA%\netscout\config` |
| Favoris, historique, données | `$XDG_DATA_HOME/netscout`, sinon `~/.local/share/netscout` | `%APPDATA%\netscout\data` |
| Rapport de plantage `crash.log` | dossier des données | dossier des données |
| Carnet des réseaux `networks.json` | dossier des données | dossier des données |
| Table des fabricants complémentaire | `oui.csv` dans le dossier de données | — |

**Mode portable** : un fichier `portable.txt` à côté de l'exécutable suffit ; réglages, favoris et historique vont alors dans le sous-dossier `donnees/` à côté de lui. L'archive `.zip` et l'option « Version portable » de l'installateur posent ce fichier. « À propos » indique l'emplacement utilisé.

**Langue** : `language` dans `settings.toml` (`"system"`, `"fr"` ou `"en"`), réglé par Réglages › Langue. Tant qu'il n'est pas réglé, NetScout prend la langue choisie dans l'installateur (`language.txt` à côté de `netscout.exe`), sinon celle du système. `netscout-cli` suit le même choix, et `--lang fr` ou `--lang en` le remplace pour une commande. Les en-têtes des CSV de la liste et du diagnostic restent les mêmes dans les deux langues, comme les clés JSON et les codes de sortie. Certaines valeurs de la liste sont traduites, comme le statut (« En ligne » ou « Online ») et la détection (« ARP seul » ou « ARP only »), et le CSV du rapport traduit aussi ses en-têtes. Pour lire la liste dans un script, utilisez `netscout-cli --json`. Pour un rapport CSV dans une langue prévisible, ajoutez `--lang fr` ou `--lang en` à la commande qui le génère.

**Nouvelles versions** : NetScout consulte automatiquement GitHub, une fois par jour au maximum, pour signaler les nouvelles versions. Vous pouvez désactiver cette vérification dans Réglages › Nouvelles versions.

**Mode ARP (Linux)** : le balayage ARP est plus fiable que le ping mais demande `CAP_NET_RAW`. Les paquets Arch et Fedora accordent la capacité eux-mêmes. Sur une compilation locale, lancer à la main :

```bash
sudo setcap cap_net_raw+ep ./target/release/netscout-arp-helper
```

Avec le mode ARP, le scan va plus vite sur le réseau local : le balayage fait au moins trois passages et mesure combien de requêtes se perdent. Quand le risque d'avoir manqué un appareil tombe sous un sur mille, une adresse restée muette est déclarée vide sans attendre le ping et le TCP (un appareil présent répond toujours à l'ARP). Sur un lien qui perd des paquets, il ajoute des passages, jusqu'à huit ; s'il doute encore, le ping et le TCP décident comme sans ARP. Le gain ne s'applique donc que sur un réseau sans perte. Derrière un routeur, rien ne change. Sans cette capacité, NetScout se rabat silencieusement sur ICMP, TCP et la table des voisins ; la fenêtre signale une fois la commande à copier. Les réglages permettent de désactiver l'ARP, la résolution de noms et la détection du système.

**Surveillance** : réglages dans la section `[watch]` de `settings.toml` ; journal `journal.jsonl` (5000 événements au plus), appareils déjà vus `known.json` et verrou `watch.lock` dans le sous-dossier `watch/` du dossier de données. Le verrou garantit qu'une seule surveillance tourne à la fois : fenêtre, commande ou tâche de fond. La tâche de fond est un service de l'utilisateur sous Linux (`~/.config/systemd/user/netscout-watch.service`) et la valeur « NetScout surveillance » de `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` sous Windows ; la décocher dans la fenêtre, ou `netscout-cli watch --background off`, l'arrête et la retire.

**Délai avant « hors ligne »** : `grace_secs` dans `[watch]`, 10 s par défaut, de 10 s à 24 h. Le départ n'est déclaré qu'après deux sondes de suivi sans réponse : le délai n'est jamais plus court que deux sondes (ni que deux passages sans la sonde de suivi). Un départ suivi d'un retour en moins de 2 minutes compte comme une micro-coupure. Pendant 60 s après un départ, seule une réponse au ping ou à l'ARP le dit revenu : la table des voisins du système garde l'appareil « confirmé » une trentaine de secondes. Avec des réglages d'avant la 0.7.0 (`version` absente), un délai de 5 min passe à 10 s et une sonde de suivi de 10 s passe à 5 s, même s'ils avaient été choisis à la main. Toute autre valeur est gardée.

**Appareils instables** : entre deux passages, une sonde de suivi envoie toutes les 5 s un ping à chaque appareil présent, puis une requête ARP s'il ne répond pas. Cela fait environ 2 paquets par seconde pour 20 appareils qui répondent au ping, et une requête ARP de plus par sonde pour chaque appareil qui l'ignore. Cet ordinateur n'est pas sondé. La fenêtre (bouton « ? » des appareils instables) et `netscout-cli watch` affichent le chiffre réel. Réglages dans `[watch]` : `instability` (`true` par défaut ; `false` coupe aussi la sonde de suivi), `followup_secs` (5 à 60), `unstable_outages` (2 à 20) et `unstable_window_mins` (5 à 60). Sans le mode ARP, la table des voisins remplace la requête ARP : une coupure de moins de 30 s environ peut alors passer inaperçue. Les critères, tels qu'ils s'affichent dans la fenêtre avec le bouton « ? » :

> Une micro-coupure, c'est un appareil présent qui ne répond plus, ni au ping ni à l'ARP, puis revient en moins de 2 minutes, qu'il ait été déclaré hors ligne entre-temps ou non.
>
> Un silence de plus de 2 minutes n'est pas une micro-coupure, c'est une absence ordinaire (hors ligne, puis retour).
>
> Une perte isolée de ping ne compte pas si l'appareil répond toujours à l'ARP : en économie d'énergie Wi-Fi, beaucoup de téléphones ignorent des pings mais répondent à l'ARP.
>
> Seuil : 3 micro-coupures en 10 min, réglable. Au-delà, un événement « instable » est écrit dans le journal, avec une notification qui suit les options existantes. L'alerte n'est relancée qu'après 10 min sans coupure.

**Diagnostic d'un appareil** : ping d'abord ; si l'appareil ignore le ping, une connexion TCP sur ses ports connus puis ceux du scan (un refus de connexion compte comme une réponse). Le diagnostic ne passe en TCP qu'après 3 pings perdus d'affilée, ou tout de suite si l'appareil n'a jamais répondu au ping. Il revient au ping dès que l'appareil y répond de nouveau. Une coupure, c'est au moins 2 sondes perdues d'affilée. L'export CSV contient une ligne par sonde : heure, horodatage, numéro, méthode, latence en millisecondes, perdue (0 ou 1).

## Ligne de commande

```bash
netscout-cli                              # réseau de l'interface active
netscout-cli 192.168.1.0/24 --json
netscout-cli --interfaces
netscout-cli watch                        # surveillance : arrivées, départs, changements d'IP
netscout-cli watch --mode discret --grace 5m
netscout-cli watch --journal
netscout-cli watch --background on        # continuer fenêtre fermée (off pour retirer)
netscout-cli watch --unstable 4 --unstable-window 15m --followup 20s
netscout-cli monitor 192.0.2.20         # diagnostic d'un appareil, jusqu'à Ctrl+C
netscout-cli monitor 192.0.2.20 --interval 500ms --duration 10m --csv sondes.csv
netscout-cli --network --public-ip           # fiche du réseau, avec l'IP publique
netscout-cli --dhcp                          # serveurs DHCP du réseau, sans prendre de bail
netscout-cli 192.168.1.0/24 --free --report rapport.pdf   # ou .html, .csv
netscout-cli watch --report rapport.html     # bilan de la surveillance en cours ou de la dernière
netscout-cli ports 192.0.2.20 --ports 3389,8080-8090   # réseau local ; sinon --outside-lan
netscout-cli printer 192.168.1.30 --community public
netscout-cli shares 192.0.2.10 192.0.2.11 --json
netscout-cli scandisk 192.0.2.10 Documents  # ouvre le partage dans ScanDisk
netscout-cli debit recevoir                  # sur l'autre PC : debit envoyer <ip> --code <code>
netscout-cli --interfaces --lang en          # une commande en anglais
```

Options : `--json`, `--timeout-ms` (1000 par défaut), `--concurrency` (512), `--ports`, `--services`, `--no-services`, `--no-names`, `--no-arp`, `--no-icmp`, `--no-os`, `--all` (hôtes hors ligne compris), `--yes` (au-delà de 65 536 adresses), `--interfaces`, `--network` (avec `--public-ip`), `--dhcp`, `--free`, `--no-titles`, `--pdf FICHIER`, et pour toutes les commandes `--lang fr|en`. Détail : `netscout-cli --help`. Options de `watch` : `--mode rapide|normal|discret|personnalise` (ou les noms anglais `fast`, `low-traffic` et `custom`), `--interval`, `--grace`, `--unknown-only`, `--sound`, `--no-notify`, `--no-arp`, `--json`, `--journal`, `--test-notification`, `--background on|off|status`, `--no-instability`, `--followup`, `--unstable`, `--unstable-window` ; détail : `netscout-cli watch --help`. Options de `monitor` : `--interval` (1s par défaut, de 0,5 à 10 s), `--duration`, `--csv`, `--json`, `--ports` ; à la fin, un bilan avec la disponibilité, la latence et la liste des coupures.

## Raccourcis

Ctrl+R scanner · Échap fermer la boîte de dialogue ou la fiche ouverte ; si aucune n'est ouverte, arrêter le scan · Tab atteindre le tableau · Flèches choisir un appareil · Entrée ouvrir sa fiche · Ctrl+F rechercher · Ctrl+E exporter · Ctrl+O importer une liste d'adresses · Ctrl+H historique · Ctrl+D favori · F10 barre de gauche.

## Construire depuis les sources

Pour lancer NetScout sans paquet :

```bash
cargo build --release -p netscout-gui -p netscout-cli -p netscout-arp-helper
./target/release/netscout          # interface
./target/release/netscout-cli      # ligne de commande
```

### Paquet Arch Linux / CachyOS

Le paquet se construit depuis l'archive des sources, qu'il faut d'abord fabriquer et copier dans `packaging/arch/` :

```bash
sh packaging/source-tarball.sh
cp dist/netscout-0.9.2.tar.gz packaging/arch/
cd packaging/arch && makepkg -si
```

Le script `netscout.install` du paquet accorde `cap_net_raw` à `netscout-arp-helper`. Pour un paquet à diffuser, `sh packaging/arch/build-in-container.sh` le construit dans un conteneur Arch, avec les réglages génériques x86-64 : un `makepkg.conf` réglé sur `-C target-cpu=native` (CachyOS) donne un binaire qui plante sur un autre processeur.

### Paquet Fedora

Le spec est `packaging/fedora/netscout.spec` (testé sous Fedora 44) ; `sh packaging/source-tarball.sh --vendor` produit l'archive des sources et celle des crates. Le RPM se construit dans un conteneur Fedora avec `rpmbuild -ba`.

### Windows

`sh packaging/windows/build-windows.sh` produit l'archive .zip, et `--installer` ajoute l'installateur (détails dans « Construire les livrables », plus bas).

## Développement

Workspace de cinq crates dans `crates/` : `netscout-core` (logique réseau, sans interface), `netscout-cli`, `netscout-gui` (Slint), `netscout-arp-helper` (le seul binaire privilégié, dépendant seulement de `libc`) et `update-notice` (annonce signée des nouvelles versions).

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Pour explorer sans toucher à ses propres données, lancer l'application avec `XDG_CONFIG_HOME` et `XDG_DATA_HOME` pointant vers des dossiers jetables.

Les textes sont écrits en français dans le code, puis traduits dans `crates/netscout-core/i18n/en.po` (cœur et ligne de commande) et `crates/netscout-gui/i18n/en/LC_MESSAGES/netscout-gui.po` (fenêtre). Les tests échouent si un texte n'a pas de traduction anglaise ou si un texte français échappe à la traduction.

### Construire les livrables

- **Sources** : `sh packaging/source-tarball.sh` écrit `dist/netscout-<version>.tar.gz` ; avec `--vendor`, il ajoute `dist/netscout-<version>-vendor.tar.gz` pour construire hors ligne sous Fedora.
- **Arch** : copier l'archive dans `packaging/arch/` puis `makepkg -si` (ou `makepkg -f` pour un paquet seul).
- **Fedora** : `rpmbuild -ba packaging/fedora/netscout.spec` dans un conteneur `registry.fedoraproject.org/fedora:44` avec `rpm-build`, `cargo`, `rust`, `gcc`, `pkgconfig(fontconfig)`, `desktop-file-utils` et `libappstream-glib`.
- **Windows** : `sh packaging/windows/build-windows.sh` produit `dist/netscout-<version>-windows-x64.zip` ; `--installer` ajoute le `-setup.exe` par Inno Setup sous Wine (`ISCC` et `WINEPREFIX` désignent l'installation à utiliser). Prérequis : cible `x86_64-pc-windows-gnu`, `mingw-w64-gcc`, `python3`.

Une nouvelle version se déclare dans `Cargo.toml`, `CHANGELOG.md` et `CHANGELOG.fr.md`, `packaging/arch/PKGBUILD`, `packaging/fedora/netscout.spec` (et son `%changelog`), le `metainfo.xml` et `packaging/windows/`.
