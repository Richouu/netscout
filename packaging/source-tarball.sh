#!/bin/sh
# Fabrique l'archive des sources dans dist/ : netscout-<version>.tar.gz, et avec --vendor
# l'archive des crates (netscout-<version>-vendor.tar.gz) pour construire hors ligne (Fedora).
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -n 1)
name="netscout-$version"
dist="$root/dist"
mkdir -p "$dist"

# Sources publiques seulement : une copie de travail qui contient encore des notes internes
# (fichier Markdown inattendu à la racine, codes de suivi : trois majuscules, un tiret, un
# numéro) est refusée. Construire depuis l'export publié.
internal=$(cd "$root" && ls -1 -- *.md 2> /dev/null | grep -vxE '(README|CHANGELOG)\.md' || true)
# Les bases IEEE des fabricants (oui.csv, oui36.csv, mam.csv) contiennent des adresses postales.
codes=$(grep -rIoE --exclude-dir=target --exclude-dir=dist --exclude-dir=.git \
    --exclude=oui.csv --exclude=oui36.csv --exclude=mam.csv '\b[A-Z]{3}-[0-9]{1,3}\b' "$root" \
    | grep -vE ':(UTF|GPL|PDF|BSL|OFL|BSD|SHA|MPL|MIT|ISO|IEC|CRC|AES|RFC|SSH|AVX|UTC)-[0-9]+$' || true)
if [ -n "$internal$codes" ]; then
    echo "Archive refusée : notes internes dans $root (construire depuis l'export publié)." >&2
    printf '%s\n' $internal >&2
    printf '%s\n' "$codes" | head -n 5 >&2
    exit 1
fi

tar -C "$root/.." \
    --exclude="$(basename "$root")/target" \
    --exclude="$(basename "$root")/dist" \
    --exclude="$(basename "$root")/.git" \
    --exclude="$(basename "$root")/packaging/arch/src" \
    --exclude="$(basename "$root")/packaging/arch/pkg" \
    --exclude="$(basename "$root")/packaging/arch/*.tar.*" \
    --transform "s|^$(basename "$root")|$name|" \
    -czf "$dist/$name.tar.gz" "$(basename "$root")"
# Inventaire : à la racine, pas d'autre Markdown que README et CHANGELOG, et aucun dossier de
# construction. Puis le contrôle des livrables. Une archive refusée n'est pas gardée.
unexpected=$(tar -tzf "$dist/$name.tar.gz" | grep -E "^$name/([^/]+\.md|(target|dist|\.git)/.*)$" \
    | grep -vxE "$name/(README|CHANGELOG)\.md" || true)
if [ -n "$unexpected" ]; then
    echo "Archive refusée : fichiers inattendus" >&2
    printf '%s\n' "$unexpected" | head -n 5 >&2
    rm -f "$dist/$name.tar.gz"
    exit 1
fi
"$root/packaging/check-release.sh" "$dist/$name.tar.gz" || { rm -f "$dist/$name.tar.gz"; exit 1; }
echo "$dist/$name.tar.gz"

if [ "${1:-}" = "--vendor" ]; then
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    (cd "$root" && cargo vendor --locked --versioned-dirs "$work/vendor" > /dev/null)
    # Licences des crates embarquées, que le paquet doit déclarer.
    (cd "$root" && cargo metadata --locked --format-version 1) | python3 -c '
import json, sys
packages = json.load(sys.stdin)["packages"]
for package in sorted(packages, key=lambda p: p["name"]):
    if package["source"]:
        print(package["name"], package["version"] + ":", package["license"])
' > "$work/vendor/LICENSE.dependencies"
    tar -C "$work" -czf "$dist/$name-vendor.tar.gz" vendor
    "$root/packaging/check-release.sh" "$dist/$name-vendor.tar.gz" || { rm -f "$dist/$name-vendor.tar.gz"; exit 1; }
    echo "$dist/$name-vendor.tar.gz"
fi
