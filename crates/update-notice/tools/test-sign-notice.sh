#!/bin/sh
# Essaie sign-notice.sh avec une clé jetable et un faux GitHub (un dossier) : aucune requête.
# Prérequis : minisign et jq.
#
#   crates/update-notice/tools/test-sign-notice.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
MINISIGN=${MINISIGN:-minisign}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MINISIGN GH="$work/gh" FAKE="$work/github"

# Faux gh : $FAKE/<tag>/ contient les fichiers, .draft existe tant que ce n'est pas publié, et
# $FAKE/latest donne la dernière version. Une version publiée refuse tout ajout.
cat > "$GH" << 'EOF'
#!/bin/sh
set -eu
echo "$*" >> "$FAKE/log"
action=$2 tag=$3
case $action in
    list)
        jq -n --arg tag "$(cat "$FAKE/latest")" '[{tagName: $tag, isLatest: true}] | map(select(.tagName != ""))' ;;
    view)
        [ -d "$FAKE/$tag" ] || exit 1
        draft=false
        [ ! -e "$FAKE/$tag/.draft" ] || draft=true
        ls "$FAKE/$tag" | jq -R '{name: ., state: "uploaded"}' |
            jq -s --arg tag "$tag" --argjson draft $draft \
                '{tagName: $tag, isDraft: $draft, isPrerelease: false, assets: .}' ;;
    upload)
        [ -e "$FAKE/$tag/.draft" ] || exit 1
        shift 5
        cp "$@" "$FAKE/$tag/" ;;
    download)
        while [ "$1" != --dir ]; do shift; done
        cp "$FAKE/$tag"/avis.json* "$2/" ;;
    edit)
        case "$*" in *"--draft=false --latest") ;; *) exit 1 ;; esac
        rm "$FAKE/$tag/.draft"
        echo "$tag" > "$FAKE/latest" ;;
    *) exit 1 ;;
esac
EOF
chmod +x "$GH"

mkdir -p "$FAKE"
echo v0.8.0 > "$FAKE/latest"
new_key() {
    "$MINISIGN" -G -E -W -p "$work/$1.pub" -s "$work/$1.key" > /dev/null 2>&1 ||
        "$MINISIGN" -G -W -p "$work/$1.pub" -s "$work/$1.key" > /dev/null
}
new_key real
new_key other
draft() {
    mkdir -p "$FAKE/v$1"
    touch "$FAKE/v$1/.draft"
    echo paquet > "$FAKE/v$1/essai-$1.tar.gz"
}

count=0
run() {
    command=$1
    version=$2
    shift 2
    "$here/sign-notice.sh" "$command" --product essai --version "$version" \
        --public-key "$work/real.pub" "$@" > "$work/out" 2>&1 < /dev/null
}
passes() {
    name=$1
    shift
    run "$@" || { echo "ÉCHEC  $name"; cat "$work/out"; exit 1; }
    count=$((count + 1))
}
# refuses NOM MESSAGE ATTENDU, puis les arguments
refuses() {
    name=$1 expected=$2
    shift 2
    if run "$@" || ! grep -qF -- "$expected" "$work/out"; then
        echo "ÉCHEC  $name : refus « $expected » attendu"
        cat "$work/out"
        exit 1
    fi
    count=$((count + 1))
}
sign="--key $work/real.key --date 2027-01-12"
github="--repository exemple/essai"
a=$work/0.9.0

# shellcheck disable=SC2086
{
    refuses "sans confirmation" "abandon" sign 0.9.0 $sign --dir "$a"
    [ ! -e "$a/avis.json" ] || { echo "ÉCHEC  avis écrit sans confirmation"; exit 1; }
    refuses "autre clé que le logiciel" "signature refusée" \
        sign 0.9.0 --key "$work/other.key" --dir "$a" --yes
    [ ! -e "$a/avis.json" ] || { echo "ÉCHEC  avis gardé malgré le refus"; exit 1; }
    refuses "version invalide" "--version" sign 0.9 $sign --dir "$a" --yes
    refuses "date invalide" "--date" sign 0.9.0 --key "$work/real.key" --date 2027-02-30 --dir "$a" --yes
    refuses "clé d'essai" "clé d'essai" sign 0.9.0 $sign --dir "$a" --yes \
        --public-key "$here/../testdata/test-key.pub"
    passes "signature" sign 0.9.0 $sign --dir "$a" --yes
    printf '{"produit":"essai","canal":"stable","version":"0.9.0","date":"2027-01-12"}\n' |
        cmp - "$a/avis.json"
    refuses "avis refait" "ne se refait pas" sign 0.9.0 $sign --dir "$a" --yes

    refuses "brouillon absent" "introuvable" attach 0.9.0 $github --dir "$a"
    draft 0.9.0
    refuses "publication sans avis" "avis" publish 0.9.0 $github --yes
    [ -e "$FAKE/v0.9.0/.draft" ] || { echo "ÉCHEC  publiée sans avis"; exit 1; }
    refuses "avis d'une autre version" "n'annonce pas" attach 0.9.1 $github --dir "$a"
    passes "avis joint" attach 0.9.0 $github --dir "$a"
    refuses "avis joint deux fois" "déjà un avis" attach 0.9.0 $github --dir "$a"
    refuses "publication sans confirmation" "abandon" publish 0.9.0 $github
    cp "$a/avis.json" "$work/keep"
    sed 's/2027-01-12/2027-01-13/' "$work/keep" > "$FAKE/v0.9.0/avis.json"
    refuses "avis modifié dans le brouillon" "signature refusée" publish 0.9.0 $github --yes
    cp "$work/keep" "$FAKE/v0.9.0/avis.json"
    passes "publication" publish 0.9.0 $github --yes
    [ ! -e "$FAKE/v0.9.0/.draft" ] && [ "$(cat "$FAKE/latest")" = v0.9.0 ]
    refuses "avis après la publication" "déjà publiée" attach 0.9.0 $github --dir "$a"

    draft 0.8.5
    passes "ancienne version signée" sign 0.8.5 $sign --dir "$work/0.8.5" --yes
    passes "ancienne version jointe" attach 0.8.5 $github --dir "$work/0.8.5"
    refuses "ancienne version publiée" "pas plus récente" publish 0.8.5 $github --yes
}

# L'avis est joint avant la publication, jamais après.
upload=$(grep -n 'release upload v0.9.0' "$FAKE/log" | cut -d: -f1)
edit=$(grep -n 'release edit v0.9.0' "$FAKE/log" | cut -d: -f1)
[ "$upload" -lt "$edit" ] || { echo "ÉCHEC  ordre"; exit 1; }
echo "OK     $count essais de sign-notice.sh"
