#!/bin/sh
# Fabrique l'archive des sources dans dist/ : netscout-<version>.tar.gz, et avec --vendor
# l'archive des crates (netscout-<version>-vendor.tar.gz) pour construire hors ligne (Fedora).
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -n 1)
name="netscout-$version"
dist="$root/dist"
mkdir -p "$dist"

tar -C "$root/.." \
    --exclude="$(basename "$root")/target" \
    --exclude="$(basename "$root")/dist" \
    --exclude="$(basename "$root")/.git" \
    --exclude="$(basename "$root")/packaging/arch/src" \
    --exclude="$(basename "$root")/packaging/arch/pkg" \
    --exclude="$(basename "$root")/packaging/arch/*.tar.*" \
    --transform "s|^$(basename "$root")|$name|" \
    -czf "$dist/$name.tar.gz" "$(basename "$root")"
# Une archive qui contient un chemin du poste ou un terme des listes du contrôle n'est pas gardée.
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
