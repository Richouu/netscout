#!/bin/sh
# Construit NetScout pour Windows (64 bits) depuis Linux : exécutables allégés et archive
# portable dist/netscout-<version>-windows-x64.zip. Avec --installer, compile aussi
# l'installateur Inno Setup (ISCC.exe sous Wine : chemin dans $ISCC, sinon l'emplacement par
# défaut ; un préfixe Wine à part se donne par $WINEPREFIX).
#
# Prérequis : rustup avec la cible x86_64-pc-windows-gnu, mingw-w64-gcc, python3.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -n 1)
target=x86_64-pc-windows-gnu
name="netscout-$version-windows-x64"
stage="$root/dist/$name"

# Les messages de panique gardent le chemin du fichier source : ceux du poste de construction
# (dossier personnel, registre cargo, toolchain, sources) sont remplacés par des chemins neutres.
# rustc applique la dernière règle qui correspond, d'où le dossier personnel en premier. Les
# options passent par CARGO_ENCODED_RUSTFLAGS (séparateur 0x1f) : un chemin peut contenir des
# espaces.
sep=$(printf '\037')
remap=""
for rule in "$HOME=/build" "${RUSTUP_HOME:-$HOME/.rustup}=/rustup" "${CARGO_HOME:-$HOME/.cargo}=/cargo" "$root=/build/netscout"; do
    remap="$remap${remap:+$sep}--remap-path-prefix=$rule"
done
export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS:+$CARGO_ENCODED_RUSTFLAGS$sep}$remap"

# Sans les symboles de débogage : 46 Mo de moins à télécharger pour l'interface.
(cd "$root" && CARGO_PROFILE_RELEASE_STRIP=symbols \
    cargo build --release --locked -p netscout-gui -p netscout-cli --target "$target")

# Une DLL absente d'un Windows Server empêcherait NetScout d'y démarrer.
python3 -I "$root/packaging/windows/check-imports.py" \
    "$root/target/$target/release/netscout.exe" "$root/target/$target/release/netscout-cli.exe"

rm -rf "$stage"
mkdir -p "$stage"
cp "$root/target/$target/release/netscout.exe" "$root/target/$target/release/netscout-cli.exe" "$stage/"

# Fichiers texte en CRLF, pour le Bloc-notes et les anciens éditeurs Windows.
crlf() { sed 's/\r*$/\r/' "$1" > "$2"; }
crlf "$root/packaging/windows/LISEZMOI.txt" "$stage/LISEZMOI.txt"
crlf "$root/packaging/windows/README.txt" "$stage/README.txt"
crlf "$root/LICENSE" "$stage/LICENSE.txt"
crlf "$root/crates/netscout-gui/ui/fonts/OFL.txt" "$stage/OFL.txt"
crlf "$root/crates/netscout-gui/ui/icons/Phosphor-LICENSE.txt" "$stage/Phosphor-LICENSE.txt"
# Le .zip est la version portable : réglages et historique dans son dossier.
crlf "$root/packaging/windows/portable.txt" "$stage/portable.txt"
(cd "$root" && cargo metadata --locked --format-version 1 --filter-platform "$target") | python3 -c '
import json, sys
metadata = json.load(sys.stdin)
used = {node["id"] for node in metadata["resolve"]["nodes"]}
for package in sorted(metadata["packages"], key=lambda p: p["name"]):
    if package["source"] and package["id"] in used:
        print(package["name"], package["version"] + ":", package["license"], end="\r\n")
' > "$stage/LICENSE.dependencies.txt"

python3 - "$root/dist" "$name" << 'PY'
import os, sys, zipfile
dist, name = sys.argv[1], sys.argv[2]
archive = os.path.join(dist, name + ".zip")
with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zip_file:
    for file in sorted(os.listdir(os.path.join(dist, name))):
        zip_file.write(os.path.join(dist, name, file), f"{name}/{file}")
print(archive)
PY
"$root/packaging/check-release.sh" "$stage" "$root/dist/$name.zip"

if [ "${1:-}" = "--installer" ]; then
    iscc=${ISCC:-"$HOME/.wine/drive_c/Program Files (x86)/Inno Setup 6/ISCC.exe"}
    if [ ! -f "$iscc" ]; then
        echo "ISCC.exe introuvable : installez Inno Setup sous Wine ou indiquez son chemin dans ISCC." >&2
        exit 1
    fi
    # winemenubuilder désactivé : Wine ne doit rien ajouter au bureau ni au menu de l'hôte.
    WINEDEBUG=-all WINEDLLOVERRIDES=winemenubuilder.exe=d wine "$iscc" /Q "/DAppVersion=$version" "/DStageDir=$(winepath -w "$stage")" \
        "/O$(winepath -w "$root/dist")" "$(winepath -w "$root/packaging/windows/netscout.iss")"
    "$root/packaging/check-release.sh" "$root/dist/netscout-$version-windows-x64-setup.exe"
    echo "$root/dist/netscout-$version-windows-x64-setup.exe"
fi
