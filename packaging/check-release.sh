#!/bin/sh
# Contrôle des livrables avant publication : aucun chemin du poste de construction ni aucun terme
# interdit ne doit s'y trouver. Les archives sont dépaquetées, avec celles qu'elles contiennent
# (.zip, .tar.*, .rpm, .pkg.tar.zst, .gz, installateur Inno Setup), puis chaque fichier est lu
# avec strings, en ASCII et en UTF-16.
#
#   packaging/check-release.sh [--terms FICHIER]... [--personal FICHIER]... LIVRABLE...
#
# Toujours cherché : le début d'un chemin de dossier personnel sous Linux. --terms ajoute des
# motifs (grep -E, un par ligne, # pour un commentaire). Ces deux règles épargnent les sources des
# crates tierces (dossier vendor/ de l'archive des dépendances), qui citent parfois ces chemins dans
# leurs exemples. --personal ajoute des motifs cherchés partout, crates tierces comprises.
# Les variables NETSCOUT_RELEASE_TERMS et NETSCOUT_RELEASE_PERSONAL donnent des listes par défaut.
# L'installateur Windows s'ouvre avec innoextract, ou à défaut dans un conteneur podman.
# Tous les livrables sont lus ; le code de sortie est 1 si l'un d'eux est fautif.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
project=$work/project.txt
personal=$work/personal.txt
# Écrit /[h]ome/ pour que ce script ne se signale pas lui-même dans l'archive des sources.
printf '%s\n' '/[h]ome/' > "$project"
: > "$personal"

# grep rend 1 quand rien ne correspond, 2 et plus sur une erreur : seule l'erreur arrête.
grep_or_none() {
    rc=0
    grep "$@" || rc=$?
    [ $rc -le 1 ] || { echo "check-release : grep a échoué (code $rc)" >&2; exit 2; }
}
add() {
    [ -f "$2" ] || { echo "check-release : $2 introuvable" >&2; exit 2; }
    grep_or_none -v -e '^[[:space:]]*$' -e '^#' "$2" >> "$1"
}
# Listes par défaut, pour les scripts de construction qui appellent ce contrôle.
[ -z "${NETSCOUT_RELEASE_TERMS:-}" ] || add "$project" "$NETSCOUT_RELEASE_TERMS"
[ -z "${NETSCOUT_RELEASE_PERSONAL:-}" ] || add "$personal" "$NETSCOUT_RELEASE_PERSONAL"
while [ $# -gt 0 ]; do
    case $1 in
        --terms) add "$project" "$2"; shift 2 ;;
        --personal) add "$personal" "$2"; shift 2 ;;
        *) break ;;
    esac
done
if [ $# -eq 0 ]; then
    sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
fi

# innoextract (1.9) ne lit pas les installateurs d'Inno Setup 6.5 et plus : à défaut, le
# programme est installé sous Wine, dans un préfixe jetable, puis le dossier installé est lu.
inno() {
    if command -v innoextract > /dev/null && innoextract -s -q -d "$2" "$1" 2> /dev/null; then
        return 0
    fi
    if ! command -v wine > /dev/null; then
        echo "check-release : ni innoextract compatible ni Wine, $1 ne peut pas être ouvert" >&2
        return 1
    fi
    rm -rf "${2:?}"/*
    WINEPREFIX=$work/wine WINEDEBUG=-all WINEDLLOVERRIDES="winemenubuilder.exe=d;mscoree,mshtml=" \
        wine "$1" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER /NOICONS \
        "/DIR=Z:$(printf '%s' "$2/app" | tr / '\\')" > /dev/null 2>&1
    WINEPREFIX=$work/wine wineserver -w 2> /dev/null || true
    # Journal de désinstallation écrit par cette installation (compte et machine qui l'ont faite) :
    # il ne fait pas partie de l'installateur.
    rm -f "$2"/app/unins*.dat
    [ -n "$(ls -A "$2/app" 2> /dev/null)" ]
}

# Dépaquette l'archive $1 dans le dossier $2. Code 3 : ce n'est pas une archive.
unpack() {
    case $(basename "$1") in
        *.zip | *.tar | *.tar.* | *.tgz | *.rpm) mkdir -p "$2" && bsdtar -xf "$1" -C "$2" ;;
        *-setup.exe) mkdir -p "$2" && inno "$1" "$2" ;;
        *.gz) mkdir -p "$2" && gzip -dc "$1" > "$2/$(basename "$1" .gz)" ;;
        *) return 3 ;;
    esac
}

# Dépaquette les archives contenues dans $1, sur 5 niveaux au plus : chacune va dans <nom>.d/.
expand() {
    level=0
    while [ $level -lt 5 ]; do
        found=$work/found
        : > "$found"
        find "$1" -type f > "$work/files"
        while IFS= read -r file; do
            [ -e "$file.d" ] && continue
            if unpack "$file" "$file.d"; then
                echo "$file" >> "$found"
            else
                [ $? -eq 3 ] || { echo "check-release : $file illisible" >&2; return 1; }
            fi
        done < "$work/files"
        [ -s "$found" ] || return 0
        level=$((level + 1))
    done
}

status=0
for item in "$@"; do
    name=$(basename "$item")
    tree=$work/tree
    rm -rf "$tree"
    mkdir -p "$tree"
    if [ -d "$item" ]; then
        cp -R "$item" "$tree/$name"
    else
        cp "$item" "$tree/$name"
    fi
    if ! expand "$tree"; then
        echo "ÉCHEC  $name : contenu non contrôlé"
        status=1
        continue
    fi
    (cd "$tree" && find . -type f -print0 | xargs -0 -r sh -c 'strings -a -f "$@"; strings -a -e l -f "$@"' sh) > "$work/strings"
    grep_or_none -v '^\./[^:]*/vendor/' "$work/strings" > "$work/own"
    grep_or_none -E -f "$project" "$work/own" > "$work/found"
    if [ -s "$personal" ]; then
        grep_or_none -E -f "$personal" "$work/strings" >> "$work/found"
    fi
    sort -u "$work/found" > "$work/hits"
    count=$(wc -l < "$work/hits")
    if [ "$count" -eq 0 ]; then
        echo "OK     $name"
    else
        echo "ÉCHEC  $name : $count chaînes interdites, dont :"
        head -n 8 "$work/hits" | cut -c 1-200 | sed 's/^/         /'
        status=1
    fi
done
exit $status
