#!/usr/bin/env bash
# verify.sh — proves all 10 flags are reachable, run from the host but
# exercising the guest's own loopback (via SSH) for every step, so any
# NAT/port quirks of this particular qemu test rig never matter --
# what's tested is the same thing a real player would reach once this
# is exported and imported with real (bridged/host-only) networking.
#
# Unlike the noob tier, flags 1/3/4 here require a real ret2libc ROP
# chain, not shellcode execution -- the guest-side python script below
# reads the gadget/string/PLT addresses straight out of the guest's
# own /opt/coreburnd with objdump, the same way a real player would
# read them out of the downloaded binary. No live leak, no empirical
# offset re-measurement needed (PAD=72 is the same fixed-layout buffer
# as every other tier in this ladder).
set -euo pipefail
cd "$(dirname "$0")/.."

KEY="keys/ctfbuilder_ed25519"
PORT=2602
HOST="ctfbuilder@127.0.0.1"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)
RELEASE_SECRET=$(cat ../organizer/release-secret.txt)
FLAG_PREFIX="${FLAG_PREFIX:-HLC}"

SSH() { ssh "${SSH_OPTS[@]}" "$HOST" "$@"; }

check() {
    local n="$1" got="$2"
    local want
    want=$(python3 -c "
import hmac, hashlib
d = hmac.new('$RELEASE_SECRET'.encode(), f'coreburn-beginner-retlibc:$n'.encode(), hashlib.sha256).hexdigest()
print(f'{FLAG_PREFIX}{{{d[:10]}}}')")
    if [ "$got" = "$want" ]; then
        echo "flag $n: OK ($got)"
    else
        echo "flag $n: MISMATCH got='$got' want='$want'" >&2
        exit 1
    fi
}

echo "== Copying the guest-side exploit runner =="
scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  scripts/guest-exploit.py "$HOST:/tmp/"

echo "== Running the full exploit chain against 127.0.0.1:7602 from inside the guest =="
OUT=$(SSH "FLAG_PREFIX='$FLAG_PREFIX' python3 /tmp/guest-exploit.py 7602 /opt/coreburnd")
echo "$OUT"

F1=$(echo "$OUT" | grep -oE "^FLAG1=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F3=$(echo "$OUT" | grep -oE "^FLAG3=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F4=$(echo "$OUT" | grep -oE "^FLAG4=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F5=$(echo "$OUT" | grep -oE "^FLAG5=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F6=$(echo "$OUT" | grep -oE "^FLAG6=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F7=$(echo "$OUT" | grep -oE "^FLAG7=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F8=$(echo "$OUT" | grep -oE "^FLAG8=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F9=$(echo "$OUT" | grep -oE "^FLAG9=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)
F10=$(echo "$OUT" | grep -oE "^FLAG10=${FLAG_PREFIX}\{[a-f0-9]{10}\}" | cut -d= -f2)

check 1 "$F1"
check 3 "$F3"
check 4 "$F4"
check 5 "$F5"
check 6 "$F6"
check 7 "$F7"
check 8 "$F8"
check 9 "$F9"
check 10 "$F10"

echo "== Flag 2: strings on the compiled binary, no exploit needed =="
F2=$(SSH "strings /opt/coreburnd" | grep -oE "${FLAG_PREFIX}\{[a-f0-9]{10}\}")
check 2 "$F2"

echo
echo "All 10 flags verified end-to-end."
