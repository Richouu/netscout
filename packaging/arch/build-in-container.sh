#!/bin/sh
# Construit le paquet Arch dans un conteneur archlinux (podman), avec les réglages génériques
# x86-64 d'Arch et non ceux de l'hôte : le makepkg.conf de CachyOS met -C target-cpu=native et
# -march=native, et un paquet construit ainsi plante (SIGILL) sur un autre processeur.
#
#   packaging/arch/build-in-container.sh
#
# Part de dist/netscout-<version>.tar.gz (fabriqué par ../source-tarball.sh s'il manque, jamais
# refait s'il existe : c'est l'archive publiée), écrit le paquet dans dist/, puis l'installe
# dans le conteneur et vérifie ses binaires avec check-portable.sh. Rien n'est installé sur
# l'hôte.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -n 1)
[ -f "$root/dist/netscout-$version.tar.gz" ] || "$root/packaging/source-tarball.sh" > /dev/null
# Archive déjà là : contrôlée de nouveau avant de servir.
"$root/packaging/check-sources.sh" "$root/dist/netscout-$version.tar.gz"
"$root/packaging/check-release.sh" "$root/dist/netscout-$version.tar.gz"
podman run --rm -v "$root:/src:ro" -v "$root/dist:/out" docker.io/library/archlinux:latest \
    sh /src/packaging/arch/container-build.sh "$version"
