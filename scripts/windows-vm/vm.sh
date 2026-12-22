#!/usr/bin/env bash
# Tests de NetScout sur un vrai Windows, dans la VM QEMU/KVM installée pour ScanDisk
# (voir ScanDisk/scripts/windows-vm/vm.sh pour l'installer).
#
#   vm.sh test [--wait SECONDES]
#                   compile pour Windows, démarre la VM sans écran ni réseau,
#                   exécute les tests et affiche le résultat ; avec --wait, attend
#                   au plus SECONDES que la VM se libère au lieu d'abandonner
#   vm.sh results   réaffiche les derniers résultats
#
# Les captures de la fenêtre (exemple snapshot) arrivent dans results/shots/ en RGBA brut :
# largeur et hauteur (u32 petit-boutiste), puis les pixels.
#
# La VM lance à l'ouverture de session le `run-tests.ps1` qu'elle trouve sur une clé
# USB contenant `autorun.flag`, puis s'éteint. NetScout a sa propre clé virtuelle
# (netscout-usb.img) : celles de ScanDisk et de SyncData ne sont pas touchées.
# Clé, fichiers préparés, pid et résultats vont dans $NETSCOUT_VM_WORK (défaut
# ~/.cache/netscout-vm), jamais dans le répertoire de la VM.
# Le disque de la VM est monté en instantané (`snapshot=on`) : rien de ce que font
# les tests n'y est conservé, disk.raw n'est jamais modifié.
# Une seule VM à la fois, tous outils confondus : verrou commun $NETSCOUT_VM_LOCK
# (défaut ~/.cache/vm-windows.lock), pris sans attendre sauf avec --wait.
# Répertoire de la VM : $NETSCOUT_VM_DIR (défaut ~/VMs/scandisk-win).
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
PROJECT=$(cd "$SCRIPT_DIR/../.." && pwd)
VM_DIR=${NETSCOUT_VM_DIR:-$HOME/VMs/scandisk-win}
DISK=$VM_DIR/disk.raw
WORK=${NETSCOUT_VM_WORK:-$HOME/.cache/netscout-vm}
USB=$WORK/netscout-usb.img
STAGE=$WORK/stage
RESULTS=${NETSCOUT_VM_RESULTS:-$WORK/results}
TARGET=x86_64-pc-windows-gnu
TEST_TIMEOUT=${NETSCOUT_VM_TIMEOUT:-2700}
export MTOOLS_SKIP_CHECK=1

die() { echo "Erreur : $*" >&2; exit 1; }

show_results() {
    [[ -f $RESULTS/results.txt ]] || die "pas de résultats dans $RESULTS"
    sed 's/^\xef\xbb\xbf//; s/\r$//' "$RESULTS/results.txt"
    echo
    echo "Résultats complets : $RESULTS/"
}

cmd_test() {
    local wait=0
    if [[ ${1:-} == --wait ]]; then
        [[ ${2:-} =~ ^[0-9]+$ ]] || die "--wait attend un nombre de secondes"
        wait=$2
    fi
    [[ -e $DISK ]] || die "VM absente ($DISK) : l'installer avec ScanDisk/scripts/windows-vm/vm.sh install <iso>"
    [[ -w /dev/kvm ]] || die "/dev/kvm inaccessible"
    local lock=${NETSCOUT_VM_LOCK:-$HOME/.cache/vm-windows.lock}
    mkdir -p "$(dirname "$lock")"
    exec 9> "$lock"
    if ((wait > 0)); then
        echo ">> Attente de la VM (verrou $lock, ${wait}s au plus)"
        flock -w "$wait" 9 || die "la VM est restée occupée ${wait}s (verrou $lock)"
    else
        flock -n 9 || die "une autre exécution de la VM est en cours (verrou $lock)"
    fi
    if fuser -s "$DISK" 2> /dev/null; then
        die "le disque de la VM est ouvert par un autre programme : une autre VM tourne"
    fi

    echo ">> Compilation Windows ($TARGET)"
    cd "$PROJECT"
    cargo build --release --target "$TARGET" -p netscout-cli -p netscout-gui --quiet
    cargo build --release --target "$TARGET" -p netscout-gui --example snapshot --quiet
    rm -rf "$STAGE" && mkdir -p "$STAGE/bin/tests"
    cargo test --target "$TARGET" --workspace --no-run --message-format=json 2>/dev/null |
        python3 -I -c '
import json, sys
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m["profile"]["test"]:
        print(m["executable"])' |
        while read -r exe; do cp "$exe" "$STAGE/bin/tests/"; done
    if command -v x86_64-w64-mingw32-strip > /dev/null; then
        x86_64-w64-mingw32-strip --strip-debug "$STAGE"/bin/tests/*.exe
    fi
    local release=${CARGO_TARGET_DIR:-target}/$TARGET/release
    python3 -I "$PROJECT/packaging/windows/check-imports.py" "$release/netscout.exe" \
        "$release/netscout-cli.exe" || die "DLL absente de certains Windows"
    cp "$release/netscout-cli.exe" "$release/netscout.exe" "$release/examples/snapshot.exe" "$STAGE/bin/"
    # PowerShell 5.1 veut un BOM UTF-8 et des fins de ligne CRLF.
    { printf '\xef\xbb\xbf'; sed 's/\r$//; s/$/\r/' "$SCRIPT_DIR/run-tests.ps1"; } > "$STAGE/run-tests.ps1"
    : > "$STAGE/autorun.flag"

    mkdir -p "$WORK"
    rm -f "$USB"
    truncate -s 2G "$USB"
    mkfs.fat -F 32 -n NETSCOUT "$USB" > /dev/null
    mcopy -i "$USB" -s "$STAGE"/* ::/

    echo ">> Démarrage de la VM sans écran (délai max ${TEST_TIMEOUT}s)"
    # L'instantané du disque est un fichier temporaire, gardé avec la clé.
    TMPDIR=$WORK timeout "$TEST_TIMEOUT" qemu-system-x86_64 -enable-kvm -machine q35 -cpu host \
        -smp "${NETSCOUT_VM_CPUS:-4}" -m "${NETSCOUT_VM_RAM:-6G}" \
        -rtc base=localtime -nic none -display none \
        -drive "file=$DISK,format=raw,if=none,id=hd0,snapshot=on" \
        -device ahci,id=ahci -device ide-hd,drive=hd0,bus=ahci.0,bootindex=1 \
        -device qemu-xhci,id=xhci -device usb-tablet \
        -drive "file=$USB,format=raw,if=none,id=usb0" \
        -device usb-storage,drive=usb0,removable=on \
        -pidfile "$WORK/qemu.pid" || {
        # Résultats partiels : ils disent où les tests se sont arrêtés.
        rm -rf "$RESULTS"
        mcopy -i "$USB" -s ::/results "$RESULTS" 2>/dev/null && show_results >&2
        die "la VM ne s'est pas éteinte à temps (délai ou plantage)"
    }

    rm -rf "$RESULTS"
    mcopy -i "$USB" -s ::/results "$RESULTS" 2>/dev/null || die "aucun résultat sur la clé USB"
    show_results
}

case ${1:-} in
    test) shift; cmd_test "$@" ;;
    results) show_results ;;
    *) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
