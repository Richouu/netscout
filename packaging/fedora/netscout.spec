# Construction : `packaging/source-tarball.sh --vendor`, copier les deux archives de dist/ dans
# ~/rpmbuild/SOURCES, puis `rpmbuild -ba packaging/fedora/netscout.spec`.
# Les crates sont embarquées (archive vendor) : la construction se fait hors ligne.
# rpmbuild lancé directement ne contrôle pas le paquet : avant une publication, le lot fini passe
# par packaging/check-release.sh.

Name:           netscout
Version:        0.9.2
Release:        1%{?dist}
Summary:        Graphical network scanner, an Advanced IP Scanner equivalent
Summary(fr):    Scanner réseau graphique, équivalent d'Advanced IP Scanner

# NetScout est sous GPL-3.0-or-later. Licences des crates embarquées (détail par crate dans
# LICENSE.dependencies) : quand une crate offre un choix « A OR B », MIT ou Apache-2.0 déjà
# présents sont retenus ; Slint est pris sous GPL-3.0-only. Polices embarquées (Inter,
# Noto Sans Mono) : OFL-1.1 ; icônes Phosphor : MIT.
License:        GPL-3.0-or-later AND GPL-3.0-only AND OFL-1.1 AND Apache-2.0 AND MIT AND Unicode-3.0 AND BSD-3-Clause AND BSD-2-Clause AND Zlib AND ISC AND BSL-1.0 AND MPL-2.0
Source0:        %{name}-%{version}.tar.gz
Source1:        %{name}-%{version}-vendor.tar.gz

ExclusiveArch:  x86_64 aarch64

BuildRequires:  cargo >= 1.92
BuildRequires:  rust >= 1.92
BuildRequires:  gcc
BuildRequires:  pkgconfig(fontconfig)
BuildRequires:  desktop-file-utils
BuildRequires:  libappstream-glib

# Chargées à l'exécution (dlopen) par winit et le rendu OpenGL : RPM ne les voit pas seul.
# Déclarées par soname, comme le veut Fedora pour une bibliothèque.
Requires:       libwayland-client.so.0()(64bit)
Requires:       libwayland-egl.so.1()(64bit)
Requires:       libxkbcommon.so.0()(64bit)
Requires:       libxkbcommon-x11.so.0()(64bit)
Requires:       libX11.so.6()(64bit)
Requires:       libXcursor.so.1()(64bit)
Requires:       libXi.so.6()(64bit)
Requires:       libXrandr.so.2()(64bit)
Requires:       libEGL.so.1()(64bit)
Requires:       hicolor-icon-theme
# Recherche des nouvelles versions.
Requires:       curl

Recommends:     xdg-utils
Recommends:     xdg-desktop-portal
Recommends:     samba-client
Recommends:     openssh-clients
Recommends:     traceroute
Suggests:       freerdp
Suggests:       remmina
Suggests:       tigervnc
Suggests:       konsole

%description
NetScout scans the local network and lists every device that answers, with its
name, MAC address, manufacturer and open services, without root privileges. An
optional ARP sweep runs in a small helper that alone holds CAP_NET_RAW.

%description -l fr
NetScout scanne le réseau local et liste chaque appareil qui répond, avec son
nom, son adresse MAC, son fabricant et ses services ouverts, sans droits root.
Un balayage ARP optionnel passe par un petit helper, seul à porter CAP_NET_RAW.

%prep
%autosetup -n %{name}-%{version} -a 1
mkdir -p .cargo
cat > .cargo/config.toml << 'TOML'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
TOML

%build
# Options Rust de Fedora si les macros sont là ; sinon de quoi produire les infos de débogage.
export RUSTFLAGS="%{?build_rustflags}%{!?build_rustflags:-Copt-level=3 -Cdebuginfo=2}"
cargo build --release --frozen --workspace

%install
install -Dpm 0755 target/release/netscout %{buildroot}%{_bindir}/netscout
install -Dpm 0755 target/release/netscout-cli %{buildroot}%{_bindir}/netscout-cli
install -Dpm 0755 target/release/netscout-arp-helper \
    %{buildroot}%{_libexecdir}/netscout/netscout-arp-helper
desktop-file-install --dir=%{buildroot}%{_datadir}/applications \
    packaging/org.netscout.NetScout.desktop
install -Dpm 0644 packaging/org.netscout.NetScout.svg \
    %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/org.netscout.NetScout.svg
install -Dpm 0644 packaging/org.netscout.NetScout-16.png \
    %{buildroot}%{_datadir}/icons/hicolor/16x16/apps/org.netscout.NetScout.png
install -Dpm 0644 packaging/org.netscout.NetScout.metainfo.xml \
    %{buildroot}%{_metainfodir}/org.netscout.NetScout.metainfo.xml
install -Dpm 0644 vendor/LICENSE.dependencies LICENSE.dependencies
install -Dpm 0644 crates/netscout-gui/ui/fonts/OFL.txt OFL.txt
install -Dpm 0644 crates/netscout-gui/ui/icons/Phosphor-LICENSE.txt Phosphor-LICENSE.txt

%check
export RUSTFLAGS="%{?build_rustflags}%{!?build_rustflags:-Copt-level=3 -Cdebuginfo=2}"
cargo test --release --frozen --workspace
desktop-file-validate %{buildroot}%{_datadir}/applications/org.netscout.NetScout.desktop
appstream-util validate-relax --nonet %{buildroot}%{_metainfodir}/org.netscout.NetScout.metainfo.xml

%files
%license LICENSE LICENSE.dependencies OFL.txt Phosphor-LICENSE.txt
%{_bindir}/netscout
%{_bindir}/netscout-cli
%dir %{_libexecdir}/netscout
# Seul binaire privilégié : RPM pose la capacité à l'installation, sans script.
%caps(cap_net_raw=ep) %{_libexecdir}/netscout/netscout-arp-helper
%{_datadir}/applications/org.netscout.NetScout.desktop
%{_datadir}/icons/hicolor/16x16/apps/org.netscout.NetScout.png
%{_datadir}/icons/hicolor/scalable/apps/org.netscout.NetScout.svg
%{_metainfodir}/org.netscout.NetScout.metainfo.xml

%changelog
* Thu Dec 24 2026 NetScout <netscout@localhost> - 0.9.2-1
- Diagnostic : durée des coupures mesurée jusqu'à la première réponse
- Rapport PDF : titres et en-têtes gardés avec leur contenu
- Réseau du client : la fenêtre explique à quoi sert le nom

* Wed Dec 23 2026 NetScout <netscout@localhost> - 0.9.1-1
- Rapport PDF : les textes longs de la liste passent à la ligne
- Exports CSV : accents reconnus par Excel
- Petits écrans : Échap et Tab répondent toujours dans une fenêtre interne
- Écran tactile : premier glissement après la souris

* Wed Dec 23 2026 NetScout <netscout@localhost> - 0.9.0-1
- Windows Server : démarrage sans le Service de réseau local sans fil
- Windows Server 2016 : détection d'un appareil par un refus de connexion
- Annonce des nouvelles versions, désactivable dans les Réglages
- Interface : confirmation des actions sensibles, tableau au clavier, petits
  écrans, actions en haut de la fiche, réglages techniques sous « Avancé »

* Mon Dec 14 2026 NetScout <netscout@localhost> - 0.8.0-1
- Interface, ligne de commande et rapports en anglais et en français
- Langue choisie à l'installation, dans les réglages ou par --lang
- Sonde de suivi : appareil désigné par sa MAC après reprise d'une IP

* Sun Dec 13 2026 NetScout <netscout@localhost> - 0.7.1-1
- Départ déclaré plus près du délai réglé
- Départ d'un appareil dont l'IP est reprise par un autre
- --report refuse une extension inconnue
- Windows : message et crash.log si le démarrage échoue

* Mon Dec 07 2026 NetScout <netscout@localhost> - 0.7.0-1
- Délai avant « hors ligne » en secondes, 10 s par défaut
- « Hors-ligne » en rouge, adresses libres en gris
- Rapport de réseau PDF, HTML et CSV
- Pastille de surveillance active, barre de progression en haut ou en bas

* Thu Dec 03 2026 NetScout <netscout@localhost> - 0.6.1-1
- Scan plus rapide sur le réseau local grâce à l'ARP
- Fenêtre de surveillance allégée, explications derrière « ? »

* Wed Dec 02 2026 NetScout <netscout@localhost> - 0.6.0-1
- Fiche du réseau, serveurs DHCP et conflits d'adresses, adresses libres
- Titres web, scan de ports d'un appareil, encre des imprimantes par SNMP
- Carnet des réseaux, rapport PDF, partages du réseau et ScanDisk, test de débit

* Wed Dec 02 2026 NetScout <netscout@localhost> - 0.5.1-1
- Durées saisies en clair dans la surveillance, focus des dialogues
- Diagnostic : TCP après 3 pings perdus, retour au ping
- Dépendances X11 de la fenêtre

* Tue Dec 01 2026 NetScout <netscout@localhost> - 0.5.0-1
- Appareils instables : micro-coupures repérées par la surveillance
- Diagnostic d'un appareil (fenêtre et netscout-cli monitor)

* Tue Dec 01 2026 NetScout <netscout@localhost> - 0.4.0-1
- Surveillance du réseau : arrivées, départs et changements d'IP, notifications
- netscout-cli watch, tâche de fond (service systemd de l'utilisateur)
- Correctif : plus d'hôtes fantômes détectés par ICMP quand la machine est chargée

* Fri Nov 13 2026 NetScout <netscout@localhost> - 0.3.1-1
- Mode portable : réglages et historique à côté du programme si portable.txt s'y trouve

* Tue Nov 10 2026 NetScout <netscout@localhost> - 0.3.0-1
- Interface retravaillée, menu du clic droit complet, loupe de zoom
- Lien direct vers l'interface des NAS Synology, Ugreen et QNAP

* Tue Nov 10 2026 NetScout <netscout@localhost> - 0.2.0-1
- Zoom de l'interface, scans récents, menu Aide avec les nouveautés
- Windows : plus d'écran noir quand la fenêtre est rouverte après réduction

* Mon Nov 09 2026 NetScout <netscout@localhost> - 0.1.0-3
- Détection du système des hôtes (colonne Système)

* Thu Nov 05 2026 NetScout <netscout@localhost> - 0.1.0-2
- Icône de fenêtre (identifiant d'application), logo redessiné, fabricant « Inconnu »

* Thu Nov 05 2026 NetScout <netscout@localhost> - 0.1.0-1
- Première version
