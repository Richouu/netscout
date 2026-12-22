#!/bin/sh
# Essaie sign-notice.sh avec une clé jetable et un faux GitHub (un dossier) : aucune requête.
# Prérequis : minisign, jq, bsdtar, flock et python3.
#
#   crates/update-notice/tools/test-sign-notice.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
MINISIGN=${MINISIGN:-minisign}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export MINISIGN GH="$work/gh" FAKE="$work/github" XDG_RUNTIME_DIR="$work"
mkdir "$FAKE" "$FAKE/assets"

# Faux gh : releases.json contient les versions et assets/ leurs fichiers, par numéro. La liste est
# rendue en deux pages, comme le fait GitHub. Une version publiée refuse tout ajout.
cat > "$GH" << 'EOF'
#!/usr/bin/env python3
import hashlib, json, os, sys
fake, args = os.environ["FAKE"], sys.argv[1:]
path = fake + "/releases.json"
with open(fake + "/log", "a") as log:
    log.write(" ".join(args) + "\n")
if os.path.exists(fake + "/broken"):
    print(open(fake + "/broken").read())
    sys.exit(0)
releases = json.load(open(path))
api = "repos/exemple/essai/releases"
if args == ["api", "--paginate", api + "?per_page=100"]:
    print(json.dumps(releases[:1]) + json.dumps(releases[1:]))
elif args[:1] == ["api"] and args[-1].startswith(api + "/assets/"):
    sys.stdout.buffer.write(open(fake + "/assets/" + args[-1].split("/")[-1], "rb").read())
elif args == ["api", api + "/latest"]:
    print(json.dumps(next(r for r in releases if r.get("latest"))))
elif args[:3] == ["api", "-X", "PATCH"] and args[4:] == ["-F", "draft=false", "-f", "make_latest=true"]:
    for release in releases:
        release["latest"] = args[3] == f"{api}/{release['id']}"
        if release["latest"]:
            release["draft"], release["immutable"] = False, True
            print(json.dumps(release))
    json.dump(releases, open(path, "w"))
elif args[:2] == ["release", "upload"]:
    release = next(r for r in releases if r["tag_name"] == args[2] and r["draft"])
    for file in args[5:]:
        data, number = open(file, "rb").read(), len(os.listdir(fake + "/assets")) + 1
        open(f"{fake}/assets/{number}", "wb").write(data)
        release["assets"].append({"id": number, "name": os.path.basename(file), "state": "uploaded",
            "size": len(data), "digest": hashlib.sha256(data).hexdigest(), "updated_at": "x"})
    json.dump(releases, open(path, "w"))
else:
    sys.exit("faux gh : " + " ".join(args))
EOF
chmod +x "$GH"

# change EXPRESSION_JQ : modifie les versions du faux GitHub.
change() {
    jq "$1" "$FAKE/releases.json" > "$work/new.json" && mv "$work/new.json" "$FAKE/releases.json"
}
new_key() {
    "$MINISIGN" -G -E -W -p "$work/$1.pub" -s "$work/$1.key" > /dev/null 2>&1 ||
        "$MINISIGN" -G -W -p "$work/$1.pub" -s "$work/$1.key" > /dev/null
    line stable "$(sed -n 2p "$work/$1.pub")" > "$work/$1.conf"
}
line() {
    echo "update-notice product=essai channel=$1 repository=exemple/essai key=$2"
}
new_key real
new_key other
line beta "$(sed -n 2p "$work/real.pub")" > "$work/beta.conf"
line stable "$(sed -n 2p "$here/../testdata/test-key.pub")" > "$work/test.conf"
line stable "" > "$work/empty.conf"

# draft VERSION [LIGNE INTÉGRÉE] : un brouillon avec une archive, un installateur et leurs sommes.
draft() {
    change ". + [{id: (length + 100), tag_name: \"v$1\", draft: true, prerelease: false, assets: []}]"
    rm -rf "$work/pack"
    mkdir "$work/pack"
    { printf 'binaire\0'; cat "$work/${2:-real}.conf"; } > "$work/pack/essai"
    (
        cd "$work/pack"
        tar -czf "essai-$1-1-x86_64.pkg.tar.gz" essai
        echo compressé > "essai-$1-windows-x64-setup.exe"
        rm essai
        sha256sum essai-* > SHA256SUMS
        "$GH" release upload "v$1" --repo exemple/essai essai-* SHA256SUMS
    )
}

count=0
config=real
run() {
    command=$1
    version=$2
    shift 2
    "$here/sign-notice.sh" "$command" --config "$work/$config.conf" --version "$version" "$@" \
        > "$work/out" 2>&1
}
broken() {
    echo "ÉCHEC  $1"
    cat "$work/out"
    exit 1
}
passes() {
    name=$1
    shift
    run "$@" < /dev/null || broken "$name"
    count=$((count + 1))
}
# refuses NOM MESSAGE ATTENDU, puis les arguments
refuses() {
    name=$1 expected=$2
    shift 2
    if run "$@" < /dev/null || ! grep -qF -- "$expected" "$work/out"; then
        broken "$name : refus « $expected » attendu"
    fi
    count=$((count + 1))
}
# meanwhile NOM MESSAGE EXPRESSION_JQ : le brouillon change pendant la question de confirmation.
meanwhile() {
    cp "$FAKE/releases.json" "$work/saved.json"
    : > "$work/out"
    if (
        until grep -q 'Publier ?' "$work/out"; do sleep 0.1; done
        change "$3"
        echo oui
    ) | run publish 0.9.0 || ! grep -qF -- "$2" "$work/out"; then
        broken "$1 : refus « $2 » attendu"
    fi
    ! grep -q PATCH "$FAKE/log" || broken "$1 : publiée"
    mv "$work/saved.json" "$FAKE/releases.json"
    count=$((count + 1))
}
published() {
    [ "$(jq -r ".[] | select(.tag_name == \"v$1\") | .draft" "$FAKE/releases.json")" = false ]
}

# Seule 0.8.0 est publiée au départ.
echo '[{"id":1,"tag_name":"v0.8.0","draft":false,"prerelease":false,"latest":true,"assets":[]}]' \
    > "$FAKE/releases.json"
a=$work/0.9.0
key=$work/real.key

refuses "sans confirmation" "abandon" sign 0.9.0 --key "$key" --dir "$a"
refuses "autre clé que le logiciel" "signature refusée" sign 0.9.0 --key "$work/other.key" --dir "$a" --yes
[ ! -e "$a/avis.json" ] || broken "avis gardé malgré le refus"
refuses "version invalide" "--version" sign 0.9 --key "$key" --dir "$a" --yes
for day in 2027-02-30 2027-13-01 27-01-12 demain ''; do
    refuses "date « $day »" "--date" sign 0.9.0 --key "$key" --date "$day" --dir "$a" --yes
done
config=test
refuses "clé d'essai" "clé d'essai" sign 0.9.0 --key "$key" --dir "$a" --yes
config=empty
refuses "sans clé" "pas de clé publique" sign 0.9.0 --key "$key" --dir "$a" --yes
config=real
passes "signature" sign 0.9.0 --key "$key" --date 2027-01-12 --dir "$a" --yes
printf '{"produit":"essai","canal":"stable","version":"0.9.0","date":"2027-01-12"}\n' |
    cmp - "$a/avis.json"
refuses "avis refait" "ne se refait pas" sign 0.9.0 --key "$key" --dir "$a" --yes

refuses "brouillon absent" "un seul brouillon" attach 0.9.0 --dir "$a"
draft 0.9.0
refuses "publication sans avis" "avis.json absent" publish 0.9.0 --yes
refuses "avis d'une autre version" "n'annonce pas" attach 0.9.1 --dir "$a"
# Signés par la bonne clé, mais jamais écrits par sign : date impossible ou vide.
for day in 2027-02-30 ''; do
    mkdir "$work/bad"
    printf '{"produit":"essai","canal":"stable","version":"0.9.0","date":"%s"}\n' "$day" > "$work/bad/avis.json"
    "$MINISIGN" -S -s "$key" -m "$work/bad/avis.json" -x "$work/bad/avis.json.minisig" > /dev/null
    refuses "avis signé, date « $day »" "date impossible" attach 0.9.0 --dir "$work/bad"
    rm -r "$work/bad"
done
passes "avis joint" attach 0.9.0 --dir "$a"
refuses "avis joint deux fois" "déjà un avis" attach 0.9.0 --dir "$a"

refuses "publication sans confirmation" "abandon" publish 0.9.0
config=beta
refuses "autre canal que l'avis" "n'annonce pas" publish 0.9.0 --yes
config=other
refuses "autre clé que l'avis" "signature refusée" publish 0.9.0 --yes
config=real
cp "$FAKE/releases.json" "$work/good.json"
change '. + [{id: 50, tag_name: "v0.10.0", draft: false, prerelease: false, assets: []}]'
refuses "plus haute version non marquée Latest" "pas plus récente que 0.10.0" publish 0.9.0 --yes
cp "$work/good.json" "$FAKE/releases.json"
change '. + [{id: 50, tag_name: "nouvelle", draft: false, prerelease: false, assets: []}]'
refuses "version publiée illisible" "illisible : nouvelle" publish 0.9.0 --yes
cp "$work/good.json" "$FAKE/releases.json"
for answer in '' '{"message":"erreur"}' '[{"tag_name":"v0.8.0"}]' '[{'; do
    echo "$answer" > "$FAKE/broken"
    refuses "réponse « $answer »" "illisibles" publish 0.9.0 --yes
    rm "$FAKE/broken"
done
change '(.[] | select(.draft) | .assets[0].state) = "starter"'
refuses "envoi inachevé" "pas complet" publish 0.9.0 --yes
cp "$work/good.json" "$FAKE/releases.json"
change '(.[] | select(.draft) | .assets) |= map(select(.name | endswith("minisig") | not))'
refuses "signature retirée" "avis.json.minisig absent" publish 0.9.0 --yes
cp "$work/good.json" "$FAKE/releases.json"
change '(.[] | select(.draft) | .assets) |= map(select(.name | test("setup") | not))'
refuses "paquet retiré" "ne correspond pas à la liste" publish 0.9.0 --yes
cp "$work/good.json" "$FAKE/releases.json"
change '(.[] | select(.draft) | .assets) |= map(select(.name | test("^avis")))'
refuses "aucun paquet" "aucun paquet" publish 0.9.0 --yes
cp "$work/good.json" "$FAKE/releases.json"
cp "$FAKE/assets/1" "$work/keep"
echo trop >> "$FAKE/assets/1"
refuses "paquet modifié" "ne correspond pas à SHA256SUMS" publish 0.9.0 --yes
cp "$work/keep" "$FAKE/assets/1"

meanwhile "signature retirée après le contrôle" "a changé" \
    '(.[] | select(.draft) | .assets) |= map(select(.name | endswith("minisig") | not))'
meanwhile "plus récente publiée après le contrôle" "pas plus récente que 0.10.0" \
    '. + [{id: 50, tag_name: "v0.10.0", draft: false, prerelease: false, assets: []}]'
meanwhile "publiée ailleurs après le contrôle" "déjà publiée" \
    '(.[] | select(.draft) | .draft) = false'
(
    flock 9
    refuses "deux publications à la fois" "en cours" publish 0.9.0 --yes
) 9> "$work/sign-notice-exemple_essai.lock"
count=$((count + 1))

passes "publication" publish 0.9.0 --yes
published 0.9.0 || broken "publication"
refuses "avis après la publication" "déjà publiée" attach 0.9.0 --dir "$a"

# Paquets construits avec une autre ligne que celle de --config.
draft 0.9.1 other
passes "0.9.1 signée" sign 0.9.1 --key "$key" --dir "$work/0.9.1" --yes
passes "0.9.1 jointe" attach 0.9.1 --dir "$work/0.9.1"
refuses "paquet d'une autre clé" "pas construit avec la ligne" publish 0.9.1 --yes
draft 0.8.5
passes "ancienne version signée" sign 0.8.5 --key "$key" --dir "$work/0.8.5" --yes
passes "ancienne version jointe" attach 0.8.5 --dir "$work/0.8.5"
refuses "ancienne version publiée" "pas plus récente que 0.9.0" publish 0.8.5 --yes

# Une seule publication, après l'ajout de l'avis.
[ "$(grep -c PATCH "$FAKE/log")" -eq 1 ] || broken "nombre de publications"
upload=$(grep -n 'release upload v0.9.0 .*avis.json' "$FAKE/log" | cut -d: -f1)
[ "$upload" -lt "$(grep -n PATCH "$FAKE/log" | cut -d: -f1)" ] || broken "ordre"
echo "OK     $count essais de sign-notice.sh"
