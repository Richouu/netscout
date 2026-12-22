#!/bin/sh
# Annonce signée d'une version, dans l'ordre imposé par GitHub : une version publiée est figée,
# l'avis doit donc être joint à son brouillon AVANT la publication. Un avis oublié ne se rattrape
# pas : il faut un nouveau numéro de version.
#
#   sign-notice.sh sign    --product NOM --version X.Y.Z --public-key FICHIER --dir DOSSIER
#                          --key CLE_SECRETE [--date AAAA-MM-JJ] [--channel stable] [--yes]
#   sign-notice.sh attach  --product NOM --version X.Y.Z --public-key FICHIER --dir DOSSIER
#                          --repository PROPRIETAIRE/DEPOT
#   sign-notice.sh publish --product NOM --version X.Y.Z --public-key FICHIER
#                          --repository PROPRIETAIRE/DEPOT [--yes]
#
# 1. sign crée avis.json et avis.json.minisig dans DOSSIER, et les relit avec la clé publique.
#    C'est la seule étape qui demande la clé secrète ; minisign demande son mot de passe.
# 2. attach les joint au brouillon vX.Y.Z, qui doit déjà contenir les paquets.
# 3. publish relit les deux fichiers dans le brouillon, puis publie la version et la marque
#    « Latest ». Elle refuse un brouillon sans avis valide, et une version qui n'est pas la plus
#    récente.
#
# --public-key est le fichier intégré au logiciel (packaging/update-key.pub) : un avis signé avec
# une autre clé est refusé ici, avant de l'être chez les utilisateurs.
# --date vaut aujourd'hui par défaut : c'est le jour affiché dans l'annonce.
#
# Clé : minisign -G -E -p update-key.pub -s SECRET (sans -E avant minisign 2). Le logiciel ne lit
# que les clés Ed25519. La clé secrète ne va jamais dans le dépôt ni sur GitHub.
# Prérequis : minisign ; gh et jq pour attach et publish.
set -eu
notice=avis.json
signature=avis.json.minisig
minisign=${MINISIGN:-minisign}
gh=${GH:-gh}

fail() {
    echo "sign-notice : $1" >&2
    exit 1
}
usage() {
    sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
}

[ $# -gt 0 ] || usage
command=$1
shift
case $command in sign | attach | publish) ;; *) usage ;; esac
product='' version='' public_key='' dir='' key='' repository='' yes=''
channel=stable
date=$(date +%F)
while [ $# -gt 0 ]; do
    case $1 in
        --yes) yes=1; shift; continue ;;
    esac
    [ $# -ge 2 ] || usage
    case $1 in
        --product) product=$2 ;;
        --version) version=$2 ;;
        --public-key) public_key=$2 ;;
        --dir) dir=$2 ;;
        --key) key=$2 ;;
        --repository) repository=$2 ;;
        --channel) channel=$2 ;;
        --date) date=$2 ;;
        *) usage ;;
    esac
    shift 2
done

matches() {
    [ "$(printf '%s\n' "$1" | wc -l)" -eq 1 ] && printf '%s\n' "$1" | grep -qE "$2"
}
matches "$product" '^[a-z][a-z0-9-]*$' || fail "--product : un nom en minuscules"
matches "$channel" '^[a-z][a-z0-9-]*$' || fail "--channel : un nom en minuscules"
matches "$version" '^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}$' ||
    fail "--version : trois nombres, par exemple 0.9.0"
[ -f "$public_key" ] || fail "--public-key : fichier introuvable"
public=$(sed -n 2p "$public_key" | tr -d '\r')
matches "$public" '^RW[A-Za-z0-9+/]{54}$' ||
    fail "$public_key ne contient pas de clé publique minisign Ed25519"
test_key=$(dirname "$0")/../testdata/test-key.pub
if [ -f "$test_key" ] && [ "$(sed -n 2p "$test_key")" = "$public" ]; then
    fail "$public_key contient la clé d'essai"
fi
command -v "$minisign" > /dev/null || fail "minisign introuvable"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

confirm() {
    [ -z "$yes" ] || return 0
    printf '%s [oui/non] ' "$1"
    read -r reply || reply=''
    [ "$reply" = oui ] || fail "abandon"
}

# Une seule écriture possible de l'avis : le contenu attendu se compare octet par octet.
content() {
    printf '{"produit":"%s","canal":"%s","version":"%s","date":"%s"}\n' \
        "$product" "$channel" "$version" "$1"
}

# L'avis et la signature du dossier $1 sont bien ceux de cette version, signés par la clé du logiciel.
verify() {
    for file in "$notice" "$signature"; do
        [ -f "$1/$file" ] || fail "$file absent"
        [ "$(wc -c < "$1/$file")" -le 4096 ] || fail "$file dépasse 4096 octets"
    done
    "$minisign" -V -H -q -P "$public" -m "$1/$notice" -x "$1/$signature" ||
        fail "signature refusée avec $public_key"
    signed=$(sed -n 's/.*"date":"\([0-9]\{4\}-[0-9]\{2\}-[0-9]\{2\}\)"}$/\1/p' "$1/$notice")
    content "$signed" | cmp -s - "$1/$notice" ||
        fail "$notice n'annonce pas $product $version ($channel)"
}

# État de la version vX.Y.Z sur GitHub ; elle doit être un brouillon.
draft() {
    [ -n "$repository" ] || usage
    command -v "$gh" > /dev/null || fail "gh introuvable"
    command -v jq > /dev/null || fail "jq introuvable"
    "$gh" release view "v$version" --repo "$repository" --json tagName,isDraft,isPrerelease,assets \
        > "$work/release.json" || fail "version v$version introuvable dans $repository"
    [ "$(jq -r .tagName "$work/release.json")" = "v$version" ] || fail "mauvaise version reçue"
    [ "$(jq -r .isDraft "$work/release.json")" = true ] ||
        fail "v$version est déjà publiée : rien ne peut y être ajouté, il faut un nouveau numéro"
    jq -r '.assets[].name' "$work/release.json" > "$work/assets"
}

# Relit l'avis tel que GitHub l'a gardé dans le brouillon.
read_back() {
    mkdir -p "$work/draft"
    "$gh" release download "v$version" --repo "$repository" --dir "$work/draft" --clobber \
        --pattern "$notice" --pattern "$signature" || fail "avis illisible dans le brouillon"
    verify "$work/draft"
}

case $command in
    sign)
        [ -n "$dir" ] && [ -n "$key" ] || usage
        [ -f "$key" ] || fail "--key : fichier introuvable"
        matches "$date" '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' && date -d "$date" > /dev/null 2>&1 ||
            fail "--date : un jour, par exemple 2027-01-12"
        for file in "$notice" "$signature"; do
            [ ! -e "$dir/$file" ] || fail "$dir/$file existe déjà : un avis ne se refait pas"
        done
        echo "Produit : $product"
        echo "Canal   : $channel"
        echo "Version : $version"
        echo "Date    : $date"
        confirm "Signer cet avis ?"
        content "$date" > "$work/$notice"
        "$minisign" -S -s "$key" -m "$work/$notice" -x "$work/$signature" \
            -c "avis de $product $version" -t "$product $channel $version $date" ||
            fail "avis non signé"
        verify "$work"
        mkdir -p "$dir"
        cp "$work/$notice" "$work/$signature" "$dir/"
        echo "Avis signé et relu : $dir/$notice et $dir/$signature"
        echo "Ensuite : sign-notice.sh attach, AVANT de publier la version."
        ;;
    attach)
        [ -n "$dir" ] || usage
        verify "$dir"
        draft
        ! grep -qxF -e "$notice" -e "$signature" "$work/assets" ||
            fail "le brouillon contient déjà un avis"
        [ -s "$work/assets" ] || fail "le brouillon ne contient encore aucun paquet"
        "$gh" release upload "v$version" --repo "$repository" "$dir/$notice" "$dir/$signature" ||
            fail "avis non joint"
        read_back
        cmp -s "$dir/$notice" "$work/draft/$notice" || fail "avis différent dans le brouillon"
        echo "Avis joint au brouillon v$version et relu."
        echo "Ensuite : sign-notice.sh publish."
        ;;
    publish)
        draft
        read_back
        [ "$(jq -r .isPrerelease "$work/release.json")" = false ] ||
            fail "v$version est une préversion : elle ne peut pas être la plus récente"
        [ "$(jq '[.assets[] | select(.state != "uploaded")] | length' "$work/release.json")" -eq 0 ] ||
            fail "un fichier du brouillon n'est pas complet"
        "$gh" release list --repo "$repository" --exclude-drafts --limit 1000 --json tagName,isLatest \
            > "$work/list.json" || fail "liste des versions illisible"
        latest=$(jq -r '.[] | select(.isLatest) | .tagName' "$work/list.json" | sed 's/^v//')
        newest=$(printf '%s\n%s\n' "$latest" "$version" | sort -V | tail -n 1)
        if [ "$latest" = "$version" ] || [ "$newest" != "$version" ]; then
            fail "$version n'est pas plus récente que $latest"
        fi
        echo "Version : $repository v$version, aujourd'hui en brouillon (dernière publiée : ${latest:-aucune})"
        echo "Avis    : $(cat "$work/draft/$notice")"
        echo "Fichiers :"
        sed 's/^/  /' "$work/assets"
        confirm "Publier ? Plus aucun fichier ne pourra être ajouté ni remplacé."
        "$gh" release edit "v$version" --repo "$repository" --draft=false --latest ||
            fail "version non publiée"
        echo "Version v$version publiée avec son avis."
        ;;
esac
