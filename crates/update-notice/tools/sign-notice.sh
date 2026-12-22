#!/bin/sh
# Annonce signée d'une version, dans l'ordre imposé par GitHub : une version publiée est figée,
# l'avis doit donc être joint à son brouillon AVANT la publication. Un avis oublié ne se rattrape
# pas : il faut un nouveau numéro de version.
#
#   sign-notice.sh sign    --config FICHIER --version X.Y.Z --key CLE_SECRETE --dir DOSSIER
#                          [--date AAAA-MM-JJ] [--yes]
#   sign-notice.sh attach  --config FICHIER --version X.Y.Z --dir DOSSIER
#   sign-notice.sh publish --config FICHIER --version X.Y.Z --packages DOSSIER
#                          --commit SHA [--yes]
#
# 1. sign crée avis.json et avis.json.minisig dans DOSSIER, et les relit avec la clé publique.
#    C'est la seule étape qui demande la clé secrète ; minisign demande son mot de passe.
# 2. attach les joint au brouillon vX.Y.Z, qui doit déjà contenir les paquets et SHA256SUMS.
# 3. publish télécharge tout le brouillon et contrôle l'avis, puis les paquets : ce sont ceux du
#    lot local --packages, déjà vérifié, avec son SHA256SUMS, et le programme de chacun contient la
#    ligne d'annonce de --config. Le brouillon doit viser le commit --commit, en entier, et le tag
#    créé par GitHub est relu après la publication. Elle publie la version et la marque « Latest ». Elle refuse une version
#    qui n'est pas au-dessus de toutes celles déjà publiées, et tout état qu'elle ne sait pas lire.
#    Tout est relu après la confirmation. GitHub ne sait pas publier « si rien n'a changé » : ne
#    lancer qu'une publication à la fois, et ne toucher ni au brouillon ni aux tags pendant ce temps.
#
# --config est le fichier intégré au logiciel (packaging/update-notice.conf) : produit, canal,
# dépôt et clé publique viennent de lui seul.
# --date vaut aujourd'hui par défaut : c'est le jour affiché dans l'annonce.
#
# Clé : minisign -G -E -p CLE.pub -s SECRET (sans -E avant minisign 2) ; la deuxième ligne de
# CLE.pub va dans --config. Le logiciel ne lit que les clés Ed25519. La clé secrète ne va jamais
# dans le dépôt ni sur GitHub.
# Prérequis : minisign ; gh et jq pour attach et publish ; bsdtar et flock pour publish.
set -eu
export LC_ALL=C.UTF-8
notice=avis.json
signature=avis.json.minisig
sums=SHA256SUMS
minisign=${MINISIGN:-minisign}
gh=${GH:-gh}

fail() {
    echo "sign-notice : $1" >&2
    exit 1
}
usage() {
    sed -n '2,/^set -eu/{/^#/s/^# \{0,1\}//p;}' "$0" >&2
    exit 2
}
need() {
    for tool in "$@"; do
        command -v "$tool" > /dev/null || fail "$tool introuvable"
    done
}

[ $# -gt 0 ] || usage
command=$1
shift
case $command in sign | attach | publish) ;; *) usage ;; esac
config='' version='' dir='' key='' packages='' commit='' yes=''
date=$(date +%F)
while [ $# -gt 0 ]; do
    case $1 in
        --yes) yes=1; shift; continue ;;
    esac
    [ $# -ge 2 ] || usage
    case $1 in
        --config) config=$2 ;;
        --version) version=$2 ;;
        --dir) dir=$2 ;;
        --key) key=$2 ;;
        --date) date=$2 ;;
        --packages) packages=$2 ;;
        --commit) commit=$2 ;;
        *) usage ;;
    esac
    shift 2
done

matches() {
    [ "$(printf '%s\n' "$1" | wc -l)" -eq 1 ] && printf '%s\n' "$1" | grep -qE "$2"
}
version_pattern='(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}'
matches "$version" "^$version_pattern\$" || fail "--version : trois nombres, par exemple 0.9.0"
valid_date() {
    matches "$1" '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' && [ "$(date -d "$1" +%F 2> /dev/null)" = "$1" ]
}

# Ligne d'annonce intégrée au logiciel, seule source du produit, du canal, du dépôt et de la clé.
[ -f "$config" ] || fail "--config : fichier introuvable"
line=$(grep '^update-notice' "$config" | tr -d '\r') || fail "$config n'a pas de ligne update-notice"
matches "$line" '^update-notice product=[a-z][a-z0-9-]* channel=[a-z][a-z0-9-]* repository=[A-Za-z0-9-]+/[A-Za-z0-9._-]+ key=[A-Za-z0-9+/=]*$' ||
    fail "ligne update-notice illisible dans $config"
field() {
    printf '%s\n' "$line" | sed "s/.* $1=\([^ ]*\).*/\1/"
}
product=$(field product)
channel=$(field channel)
repository=$(field repository)
public=$(field key)
matches "$public" '^RW[A-Za-z0-9+/]{54}$' || fail "$config n'a pas de clé publique minisign Ed25519"
test_key=$(dirname "$0")/../testdata/test-key.pub
if [ -f "$test_key" ] && [ "$(sed -n 2p "$test_key")" = "$public" ]; then
    fail "$config contient la clé d'essai"
fi
need "$minisign"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

confirm() {
    [ -z "$yes" ] || return 0
    printf '%s [oui/non] ' "$1"
    read -r reply || reply=''
    [ "$reply" = oui ] || fail "abandon"
}

# Une seule écriture possible de l'avis : le contenu attendu se compare octet par octet. Tout avis
# accepté ici l'est donc aussi par le logiciel, qui tolère davantage.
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
        fail "signature refusée avec la clé de $config"
    signed=$(sed -n 's/.*"date":"\([^"]*\)"}$/\1/p' "$1/$notice")
    valid_date "$signed" || fail "date impossible dans $notice"
    content "$signed" | cmp -s - "$1/$notice" ||
        fail "$notice n'annonce pas $product $version ($channel)"
}

# Lit toutes les versions du dépôt, puis le brouillon vX.Y.Z dans $work/draft.json.
read_draft() {
    "$gh" api --paginate "repos/$repository/releases?per_page=100" > "$work/pages.json" ||
        fail "versions de $repository illisibles"
    jq -es 'if length > 0 and all(type == "array") then add else error("pages") end
        | if all(.[]; (.id | type) == "number" and (.tag_name | type) == "string"
            and (.draft | type) == "boolean" and (.prerelease | type) == "boolean"
            and (.assets | type) == "array") then . else error("champs") end' \
        "$work/pages.json" > "$work/releases.json" 2> /dev/null ||
        fail "versions de $repository illisibles"
    jq --arg tag "v$version" '[.[] | select(.tag_name == $tag)]' "$work/releases.json" > "$work/same.json"
    [ "$(jq length "$work/same.json")" -eq 1 ] ||
        fail "il faut un seul brouillon v$version dans $repository"
    jq '.[0]' "$work/same.json" > "$work/draft.json"
    [ "$(jq .draft "$work/draft.json")" = true ] ||
        fail "v$version est déjà publiée : rien ne peut y être ajouté, il faut un nouveau numéro"
    [ "$(jq .prerelease "$work/draft.json")" = false ] ||
        fail "v$version est une préversion : elle ne peut pas être la plus récente"
    jq -e 'all(.assets[]; (.id | type) == "number" and .state == "uploaded")' \
        "$work/draft.json" > /dev/null || fail "un fichier du brouillon n'est pas complet"
    jq -r '.assets[].name' "$work/draft.json" | sort > "$work/assets"
    ! grep -qvE '^[A-Za-z0-9][A-Za-z0-9._+~-]*$' "$work/assets" || fail "nom de fichier inattendu"
    [ -z "$(uniq -d "$work/assets")" ] || fail "deux fichiers du même nom dans le brouillon"
}

# Ce qui identifie le brouillon contrôlé : son numéro, son commit et chacun de ses fichiers.
fingerprint() {
    jq -S '{id, tag_name, target_commitish, assets: [.assets[] | {id, name, size, digest, updated_at}] | sort_by(.id)}' "$1"
}

# Télécharge dans $work/draft les fichiers nommés, ou tous.
download() {
    rm -rf "$work/draft"
    mkdir "$work/draft"
    for name in ${*:-$(cat "$work/assets")}; do
        id=$(jq -e --arg name "$name" '.assets[] | select(.name == $name) | .id' "$work/draft.json") ||
            fail "$name absent du brouillon"
        "$gh" api -H "Accept: application/octet-stream" "repos/$repository/releases/assets/$id" \
            > "$work/draft/$name" || fail "$name : téléchargement impossible"
    done
}

# Au-dessus de toutes les versions publiées, quelle que soit celle marquée « Latest ».
check_newest() {
    jq -r '.[] | select((.draft or .prerelease) | not) | .tag_name' "$work/releases.json" > "$work/published"
    ! grep -qvE "^v$version_pattern\$" "$work/published" ||
        fail "version publiée illisible : $(grep -vE "^v$version_pattern\$" "$work/published" | head -n 1)"
    highest=$(sed 's/^v//' "$work/published" | sort -V | tail -n 1)
    if [ "$highest" = "$version" ] ||
        [ "$(printf '%s\n%s\n' "$highest" "$version" | sort -V | tail -n 1)" != "$version" ]; then
        fail "$version n'est pas plus récente que $highest"
    fi
}

# Un tag déjà là l'emporterait sur le commit visé par le brouillon.
check_no_tag() {
    "$gh" api "repos/$repository/git/matching-refs/tags/v$version" > "$work/tags.json" &&
        jq -e --arg ref "refs/tags/v$version" 'type == "array" and all(.[]; .ref != $ref)' \
            "$work/tags.json" > /dev/null || fail "le tag v$version existe déjà ou est illisible"
}

# Le fichier $1 est un programme Linux ou Windows qui contient la ligne de --config.
check_program() {
    case $(head -c 4 "$1" | od -An -tx1 | tr -d ' \n') in
        7f454c46 | 4d5a*) ;;
        *) fail "$2 : le programme $product n'est pas un exécutable" ;;
    esac
    grep -aqF -- "$line" "$1" ||
        fail "$2 : programme construit sans la ligne update-notice de $config"
}

# Le brouillon contient exactement le lot local. Les sources ne prouvent rien sur les programmes :
# il faut au moins un paquet dont le programme a été lu.
check_packages() {
    grep -vxF -e "$notice" -e "$signature" -e "$sums" "$work/assets" > "$work/packages" ||
        fail "le brouillon ne contient aucun paquet"
    [ -f "$work/draft/$sums" ] || fail "$sums absent du brouillon"
    cmp -s "$packages/$sums" "$work/draft/$sums" || fail "$sums n'est pas celui de $packages"
    sed 's/^[0-9a-f]\{64\} [ *]//' "$work/draft/$sums" | sort | cmp -s - "$work/packages" ||
        fail "$sums ne correspond pas à la liste des paquets"
    for place in "$packages" "$work/draft"; do
        (cd "$place" && sha256sum --strict --quiet -c "$sums") > /dev/null 2>&1 ||
            fail "un paquet de $place ne correspond pas à $sums"
    done
    checked=0
    while IFS= read -r name; do
        case $name in
            "$product-$version.tar.gz" | "$product-$version-vendor.tar.gz") continue ;;
            "$product-$version"-*-setup.exe)
                echo "Somme seule contrôlée : $name (installateur compressé)"
                continue
                ;;
            "$product-$version"-*.exe) cp "$work/draft/$name" "$work/program" ;;
            "$product-$version"-*.zip | "$product-$version"-*.rpm | "$product-$version"-*.tar.*)
                rm -rf "$work/open"
                mkdir "$work/open"
                bsdtar -xf "$work/draft/$name" -C "$work/open" || fail "$name illisible"
                # Fichiers seulement : un paquet a aussi des dossiers au nom du produit.
                find "$work/open" -type f \( -name "$product" -o -name "$product.exe" \) > "$work/found"
                [ "$(wc -l < "$work/found")" -eq 1 ] ||
                    fail "$name ne contient pas un et un seul programme $product"
                cp "$(cat "$work/found")" "$work/program"
                ;;
            *) fail "$name n'est pas un paquet connu de $product $version" ;;
        esac
        check_program "$work/program" "$name"
        checked=$((checked + 1))
    done < "$work/packages"
    [ "$checked" -gt 0 ] || fail "aucun paquet avec un programme $product lisible"
}

case $command in
    sign)
        [ -n "$dir" ] && [ -n "$key" ] || usage
        [ -f "$key" ] || fail "--key : fichier introuvable"
        valid_date "$date" || fail "--date : un jour, par exemple 2027-01-12"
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
        need "$gh" jq
        verify "$dir"
        read_draft
        ! grep -qxF -e "$notice" -e "$signature" "$work/assets" ||
            fail "le brouillon contient déjà un avis"
        grep -qxF "$sums" "$work/assets" || fail "le brouillon ne contient pas encore $sums"
        "$gh" release upload "v$version" --repo "$repository" "$dir/$notice" "$dir/$signature" ||
            fail "avis non joint"
        read_draft
        download "$notice" "$signature"
        verify "$work/draft"
        cmp -s "$dir/$notice" "$work/draft/$notice" || fail "avis différent dans le brouillon"
        echo "Avis joint au brouillon v$version et relu."
        echo "Ensuite : sign-notice.sh publish."
        ;;
    publish)
        matches "$commit" '^[0-9a-f]{40}$' || fail "--commit : les 40 caractères du commit publié"
        [ -f "$packages/$sums" ] || fail "--packages : dossier du lot local, avec son $sums"
        need "$gh" jq bsdtar flock
        exec 9> "${XDG_RUNTIME_DIR:-/tmp}/sign-notice-$(printf %s "$repository" | tr / _).lock"
        flock -n 9 || fail "une autre publication de $repository est en cours"
        read_draft
        [ "$(jq -r .target_commitish "$work/draft.json")" = "$commit" ] ||
            fail "le brouillon ne vise pas le commit $commit"
        check_no_tag
        check_newest
        download
        verify "$work/draft"
        check_packages
        fingerprint "$work/draft.json" > "$work/before"
        echo "Version  : $repository v$version, aujourd'hui en brouillon (la plus haute publiée : ${highest:-aucune})"
        echo "Commit   : $commit"
        echo "Avis     : $(cat "$work/draft/$notice")"
        echo "Fichiers :"
        sed 's/^/  /' "$work/assets"
        confirm "Publier ? Plus aucun fichier ne pourra être ajouté ni remplacé."
        read_draft
        check_newest
        fingerprint "$work/draft.json" | cmp -s - "$work/before" ||
            fail "le brouillon a changé depuis le contrôle : rien n'est publié"
        check_no_tag
        id=$(jq .id "$work/draft.json")
        "$gh" api -X PATCH "repos/$repository/releases/$id" -F draft=false -f make_latest=true \
            > "$work/published.json" || fail "publication refusée ou incertaine : vérifier sur GitHub"
        "$gh" api "repos/$repository/releases/latest" > "$work/latest.json" ||
            fail "publiée, mais la dernière version est illisible : vérifier sur GitHub"
        fingerprint "$work/latest.json" | cmp -s - "$work/before" ||
            fail "publiée, mais la dernière version n'est pas celle contrôlée : vérifier sur GitHub"
        "$gh" api "repos/$repository/git/ref/tags/v$version" > "$work/tag.json" &&
            [ "$(jq -r .object.sha "$work/tag.json")" = "$commit" ] ||
            fail "publiée, mais le tag v$version ne désigne pas $commit : vérifier sur GitHub"
        [ "$(jq .immutable "$work/latest.json")" = true ] ||
            echo "ATTENTION : GitHub n'a pas figé cette version (réglage « immutable releases » du dépôt)."
        echo "Version v$version publiée avec son avis."
        ;;
esac
