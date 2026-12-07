#!/bin/sh
# Vérifie qu'un paquet Arch de NetScout tourne sur un x86-64 de base (SSE2), sans AVX ni AVX-512 :
#   check-portable.sh <paquet.pkg.tar.zst>
# 1. Désassemble netscout, netscout-cli et netscout-arp-helper et compte les registres AVX-512
#    (zmm, k0 à k7) et AVX2 (ymm). Construit avec -C target-cpu=native sur un Zen 5, netscout en
#    a plus de 100 000. Construit en x86-64 générique, il n'en reste que dans le code que des
#    crates choisissent à l'exécution selon le processeur (is_x86_feature_detected) : 26
#    instructions zmm dans le CRC de crc32fast (via png, fenêtre seulement), des ymm dans
#    memchr, crc32fast, simd-adler32 et zune-jpeg. Au-delà de ZMM_MAX, c'est un échec.
# 2. Lance chaque binaire dans qemu-x86_64 -cpu qemu64 (x86-64 de base, sans AVX), HOME et
#    dossiers XDG jetables : une instruction illégale donne le code 132. La fenêtre graphique
#    n'a pas d'écran : elle doit seulement démarrer puis s'arrêter sans SIGILL.
# Il faut objdump (binutils), qemu-x86_64 (qemu-user) et, pour netscout, ses bibliothèques.
set -u
pkg=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar -C "$work" -xf "$pkg"
failed=0
ZMM_MAX=64
for bin in usr/bin/netscout usr/bin/netscout-cli usr/lib/netscout/netscout-arp-helper; do
    objdump -d --no-show-raw-insn "$work/$bin" > "$work/asm.txt"
    zmm=$(grep -c '%zmm' "$work/asm.txt")
    mask=$(grep -cE '%k[0-7]\b' "$work/asm.txt")
    ymm=$(grep -c '%ymm' "$work/asm.txt")
    status=OK
    [ $((zmm + mask)) -le $ZMM_MAX ] || { status=ÉCHEC; failed=1; }
    echo "$status  désassemblage $(basename "$bin") : zmm $zmm, k0-k7 $mask, ymm $ymm"
done
export HOME="$work/home" XDG_CONFIG_HOME="$work/config" XDG_DATA_HOME="$work/data"
mkdir -p "$HOME"
unset DISPLAY WAYLAND_DISPLAY
for command in "usr/bin/netscout-cli --version" "usr/lib/netscout/netscout-arp-helper --help" "usr/bin/netscout --version"; do
    set -- $command
    timeout 60 qemu-x86_64 -cpu qemu64 "$work/$1" "$2" > "$work/out.txt" 2>&1
    code=$?
    status=OK
    if [ "$code" -eq 132 ] || grep -q 'Illegal instruction' "$work/out.txt"; then
        status=ÉCHEC
        failed=1
    fi
    echo "$status  qemu64 $(basename "$1") $2 : code $code, $(tail -n 1 "$work/out.txt")"
done
exit $failed
