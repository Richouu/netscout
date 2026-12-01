#!/usr/bin/env bash
# Tests de NetScout sur un vrai Windows, dans la VM QEMU/KVM installée pour ScanDisk
# (voir ScanDisk/scripts/windows-vm/vm.sh pour l'installer).
#
#   vm.sh test      compile pour Windows, démarre la VM sans écran ni réseau,
#                   exécute les tests et affiche le résultat
#   vm.sh results   réaffiche les derniers résultats
#
# La VM lance à l'ouverture de session le `run-tests.ps1` qu'elle trouve sur une clé
# USB contenant `autorun.flag`, puis s'éteint. NetScout a sa propre clé virtuelle
# (netscout-usb.img) : celles de ScanDisk et de SyncData ne sont pas touchées.
# Le disque de la VM est monté en instantané (`snapshot=on`) : rien de ce que font
# les tests n'y est conservé, disk.raw n'est jamais modifié.
# Une seule VM à la fois, tous outils confondus : verrou commun $NETSCOUT_VM_LOCK
# (défaut ~/.cache/vm-windows.lock), pris sans attendre.
# Répertoire de la VM : $NETSCOUT_VM_DIR (défaut ~/VMs/scandisk-win).
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
PROJECT=$(cd "$SCRIPT_DIR/../.." && pwd)
VM_DIR=${NETSCOUT_VM_DIR:-$HOME/VMs/scandisk-win}
DISK=$VM_DIR/disk.raw
USB=$VM_DIR/netscout-usb.img
STAGE=$VM_DIR/netscout-stage
RESULTS=${NETSCOUT_VM_RESULTS:-$VM_DIR/netscout-results}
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
    [[ -e $DISK ]] || die "VM absente ($DISK) : l'installer avec ScanDisk/scripts/windows-vm/vm.sh install <iso>"
    [[ -w /dev/kvm ]] || die "/dev/kvm inaccessible"
    local lock=${NETSCOUT_VM_LOCK:-$HOME/.cache/vm-windows.lock}
    mkdir -p "$(dirname "$lock")"
    exec 9> "$lock"
    flock -n 9 || die "une autre exécution de la VM est en cours (verrou $lock)"
    if fuser -s "$DISK" 2> /dev/null; then
        die "le disque de la VM est ouvert par un autre programme : une autre VM tourne"
    fi

    echo ">> Compilation Windows ($TARGET)"
    cd "$PROJECT"
    cargo build --release --target "$TARGET" -p netscout-cli -p netscout-gui --quiet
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
    cp "$release/netscout-cli.exe" "$release/netscout.exe" "$STAGE/bin/"
    # PowerShell 5.1 veut un BOM UTF-8 et des fins de ligne CRLF.
    { printf '\xef\xbb\xbf'; sed 's/\r$//; s/$/\r/' "$SCRIPT_DIR/run-tests.ps1"; } > "$STAGE/run-tests.ps1"
    : > "$STAGE/autorun.flag"

    rm -f "$USB"
    truncate -s 2G "$USB"
    mkfs.fat -F 32 -n NETSCOUT "$USB" > /dev/null
    mcopy -i "$USB" -s "$STAGE"/* ::/

    echo ">> Démarrage de la VM sans écran (délai max ${TEST_TIMEOUT}s)"
    # L'instantané du disque est un fichier temporaire : le garder à côté de la VM.
    TMPDIR=$VM_DIR timeout "$TEST_TIMEOUT" qemu-system-x86_64 -enable-kvm -machine q35 -cpu host \
        -smp "${NETSCOUT_VM_CPUS:-4}" -m "${NETSCOUT_VM_RAM:-6G}" \
        -rtc base=localtime -nic none -display none \
        -drive "file=$DISK,format=raw,if=none,id=hd0,snapshot=on" \
        -device ahci,id=ahci -device ide-hd,drive=hd0,bus=ahci.0,bootindex=1 \
        -device qemu-xhci,id=xhci -device usb-tablet \
        -drive "file=$USB,format=raw,if=none,id=usb0" \
        -device usb-storage,drive=usb0,removable=on \
        -pidfile "$VM_DIR/netscout-qemu.pid" ||
        die "la VM ne s'est pas éteinte à temps (délai ou plantage)"

    rm -rf "$RESULTS"
    mcopy -i "$USB" -s ::/results "$RESULTS" 2>/dev/null || die "aucun résultat sur la clé USB"
    show_results
}

case ${1:-} in
    test) cmd_test ;;
    results) show_results ;;
    *) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
