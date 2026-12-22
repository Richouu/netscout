#!/bin/sh
# Exécuté dans un conteneur archlinux par build-in-container.sh : construit le paquet en
# utilisateur non root avec le makepkg.conf d'Arch (x86-64 générique), le copie dans /out,
# l'installe, puis vérifie avec check-portable.sh qu'il tourne sur un x86-64 de base.
set -eu
version=$1
pacman -Syu --noconfirm --needed base-devel rust qemu-user binutils >/dev/null
# Bibliothèques liées à la construction et police des tests, déclarées par le PKGBUILD.
depends=$(bash -c '. /src/packaging/arch/PKGBUILD; echo "${depends[@]} ${checkdepends[@]}"')
pacman -S --noconfirm --needed $depends >/dev/null
grep -q 'native' /etc/makepkg.conf /etc/makepkg.conf.d/*.conf 2>/dev/null && { echo "makepkg.conf du conteneur réglé sur native"; exit 1; }
useradd -m builder
# Hors du dossier personnel : makepkg note le dossier de construction dans .BUILDINFO.
mkdir -p /build/b
cp /src/packaging/arch/PKGBUILD /src/packaging/arch/netscout.install "/src/dist/netscout-$version.tar.gz" /build/b/
chown -R builder /build
su builder -c 'cd /build/b && makepkg --noconfirm > makepkg.log 2>&1 || { tail -60 makepkg.log; exit 1; }'
pkg=$(ls /build/b/netscout-[0-9]*-x86_64.pkg.tar.zst)
sh /src/packaging/check-release.sh "$pkg"
cp "$pkg" /out/
pacman -U --noconfirm "$pkg" >/dev/null
sh /src/packaging/arch/check-portable.sh "$pkg"
