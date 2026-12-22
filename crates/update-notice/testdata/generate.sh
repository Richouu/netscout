#!/bin/sh
# Refait les avis d'essai signés : une clé d'essai neuve, qui n'est pas gardée, signe chaque avis.
# À relancer pour ajouter un cas, puis committer tout le dossier. Demande minisign.
#
#   crates/update-notice/testdata/generate.sh
#
# test-key.pub est refusée par le module hors de ses propres tests : elle ne peut pas servir dans
# un logiciel publié.
set -eu
cd "$(dirname "$0")"
minisign=${MINISIGN:-minisign}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# -E choisit Ed25519 depuis minisign 2 ; les versions d'avant ne connaissent que lui.
new_key() {
    "$minisign" -G -E -W -p "$work/$1.pub" -s "$work/$1.key" > /dev/null 2>&1 ||
        "$minisign" -G -W -p "$work/$1.pub" -s "$work/$1.key" > /dev/null
}
new_key test
new_key other
{
    echo "untrusted comment: CLE D'ESSAI, refusee dans un logiciel publie"
    sed -n 2p "$work/test.pub"
} > test-key.pub
{
    echo "untrusted comment: autre cle d'essai"
    sed -n 2p "$work/other.pub"
} > other-key.pub

# notice NOM PRODUIT CANAL VERSION DATE [CLE [OPTION]]
notice() {
    printf '{"produit":"%s","canal":"%s","version":"%s","date":"%s"%s}\n' \
        "$2" "$3" "$4" "$5" "${extra:-}" > "$1.json"
    # shellcheck disable=SC2086
    "$minisign" -S ${7:-} -s "$work/${6:-test}.key" -m "$1.json" -x "$1.json.minisig" \
        -c "avis d'essai" -t "avis d'essai" > /dev/null
}
rm -f ./*.json ./*.minisig
notice 0.7.0 essai stable 0.7.0 2026-11-02
notice 0.8.0 essai stable 0.8.0 2026-12-14
notice 0.9.0 essai stable 0.9.0 2027-01-12
notice 0.9.0-changed essai stable 0.9.0 2027-01-13
notice 0.10.0 essai stable 0.10.0 2027-02-01
notice other-product autre stable 0.9.0 2027-01-12
notice other-channel essai beta 0.9.0 2027-01-12
notice other-key essai stable 0.10.0 2027-01-12 other
notice legacy essai stable 0.9.0 2027-01-12 test -l
notice bad-version essai stable 0.9.0-rc1 2027-01-12
notice bad-date essai stable 0.9.0 2027-02-30
extra=',"lien":"https://example.org/"'
notice extra-field essai stable 0.9.0 2027-01-12
