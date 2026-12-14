#!/bin/sh
# Refuse des sources qui contiennent des notes internes : un fichier Markdown à la racine autre que
# README, README.fr et CHANGELOG, ou un code de suivi (trois majuscules, un tiret, un numéro) hors
# des identifiants standard. Une archive est dépaquetée d'abord, et son inventaire vérifié : un
# seul dossier racine, sans dossier de construction (target, dist, .git).
#
#   packaging/check-sources.sh DOSSIER|ARCHIVE.tar.gz
set -eu
[ $# -eq 1 ] || { sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# grep rend 1 quand rien ne correspond, 2 et plus sur une erreur de lecture : seule l'erreur arrête.
grep_or_none() {
    rc=0
    grep "$@" || rc=$?
    [ $rc -le 1 ] || { echo "check-sources : grep a échoué (code $rc)" >&2; exit 2; }
}

if [ -d "$1" ]; then
    dir=$1
else
    mkdir "$work/x"
    tar -xzf "$1" -C "$work/x"
    find "$work/x" -mindepth 1 -maxdepth 1 > "$work/roots"
    [ "$(wc -l < "$work/roots")" -eq 1 ] || { echo "Sources refusées : plusieurs dossiers racine dans $1" >&2; exit 1; }
    dir=$(cat "$work/roots")
    find "$dir" -mindepth 1 -maxdepth 1 \( -name target -o -name dist -o -name .git \) > "$work/built"
    if [ -s "$work/built" ]; then
        echo "Sources refusées : dossier de construction dans $1" >&2
        exit 1
    fi
fi

find "$dir" -mindepth 1 -maxdepth 1 -name '*.md' ! -name README.md ! -name README.fr.md ! -name CHANGELOG.md ! -name CHANGELOG.fr.md > "$work/internal"
# Les bases IEEE des fabricants contiennent des adresses postales ; packaging/arch/src et pkg sont
# les dossiers de travail de makepkg, jamais archivés.
(cd "$dir" && grep_or_none -rIoE --exclude-dir=target --exclude-dir=dist --exclude-dir=.git \
    '\b[A-Z]{3}-[0-9]{1,3}\b' .) > "$work/codes.all"
grep_or_none -vE '^\./(crates/netscout-core/data/(oui|oui36|mam)\.csv|packaging/arch/(src|pkg)/)' \
    "$work/codes.all" > "$work/codes.own"
grep_or_none -vE ':(UTF|GPL|PDF|BSL|OFL|BSD|SHA|MPL|MIT|ISO|IEC|CRC|AES|RFC|SSH|AVX|UTC)-[0-9]+$' \
    "$work/codes.own" > "$work/codes"
if [ -s "$work/internal" ] || [ -s "$work/codes" ]; then
    echo "Sources refusées : notes internes dans $1 (construire depuis l'export publié)." >&2
    cat "$work/internal" >&2
    head -n 5 "$work/codes" >&2
    exit 1
fi
echo "OK     sources $1"
