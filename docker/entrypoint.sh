#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET
FLAG_PREFIX="${FLAG_PREFIX:-HLC}"
export FLAG_PREFIX

flag() { python3 /opt/generate_flags.py "$1"; }

SVC_PASSWORD="Fenwick-Legacy-4!"

echo "[*] Initializing Fenwick Systems coreburnd (beginner/retlibc build)..."

# --- Binary-patch flag 2 into the compiled coreburnd, now that -------
# --- CTF_SECRET is actually known (it wasn't at image-build time) ----
python3 - "$(flag 2)" <<'PYEOF'
import sys
real_flag = sys.argv[1].encode()
assert len(real_flag) == 15, f"flag must be exactly 15 bytes, got {len(real_flag)}"
placeholder = b"HLC{XXXXXXXXXX}"
with open("/opt/coreburnd", "rb") as f:
    data = f.read()
assert placeholder in data, "placeholder not found in binary -- build changed?"
data = data.replace(placeholder, real_flag)
with open("/opt/coreburnd", "wb") as f:
    f.write(data)
PYEOF
chmod 755 /opt/coreburnd

# --- Public challenge-file copy (served over HTTP, no secrets beyond --
# --- the per-deployment flag 2 the binary is allowed to leak via -------
# --- `strings`, same as every other box's download-the-binary flow) ---
mkdir -p /opt/challenge
cp /opt/coreburnd /opt/challenge/coreburnd
chmod 644 /opt/challenge/coreburnd

# --- Linux account running the service -----------------------------
if ! id svc_coreburn &>/dev/null; then
    useradd -m -s /bin/bash svc_coreburn
fi
echo "svc_coreburn:${SVC_PASSWORD}" | chpasswd

HOME_DIR="/home/svc_coreburn"

# --- Flag 4: dropped in the service's own CWD, readable the instant --
# --- the exploit spawns a shell as svc_coreburn -----------------------
mkdir -p /opt/run
echo "$(flag 4)" > /opt/run/exploit_confirmed.txt
chown svc_coreburn:svc_coreburn /opt/run/exploit_confirmed.txt
chmod 644 /opt/run/exploit_confirmed.txt

# --- Flag 5: home dir -------------------------------------------------
echo "$(flag 5)" > "$HOME_DIR/user.txt"
chmod 600 "$HOME_DIR/user.txt"

# --- Flag 6: privesc hint (SUID find -- classic GTFOBins target) -----
cat << EOF > "$HOME_DIR/notes.txt"
Fenwick field-logging box, decommission list item #4b:

- coreburnd on this unit was patched for NX after the last incident.
  Canary and PIE are still backlogged.
- Ops left 'find' SUID root on this unit years ago for a log-rotation
  script that's since been retired. Never got cleaned up.

Flag 6: $(flag 6)
EOF
chown -R svc_coreburn:svc_coreburn "$HOME_DIR"
chmod 644 "$HOME_DIR/notes.txt"

# --- SUID find: the actual privesc vector -----------------------------
chmod u+s /usr/bin/find

# --- Flag 7: discovery token -- printed by a tiny SUID-root helper so --
# --- finding+running it (before you've actually escalated) is its own -
# --- checkpoint, same shape as flag 3's RIP-control checkpoint --------
mkdir -p /root
cat << EOF > /root/.suid_find_token
Flag 7 (you found the SUID bit on /usr/bin/find -- now use it): $(flag 7)
EOF
chmod 644 /root/.suid_find_token

# --- Flag 8: reachable only once find's SUID bit is actually used to --
# --- read a root-only file -------------------------------------------
cat << EOF > /root/escalated.txt
Flag 8: $(flag 8)
EOF
chmod 600 /root/escalated.txt

# --- Flag 9: root audit note ------------------------------------------
cat << EOF > /root/audit_notes.txt
Fenwick Systems coreburnd audit, unit 2 of 8. NX finally landed on this
one after the noob-tier incident report. Canary and PIE are still on
the backlog. Someone will fix that before it reaches the field. Someone
always says that.

Flag 9: $(flag 9)
EOF
chmod 600 /root/audit_notes.txt

# --- Flag 10: final root flag ------------------------------------------
echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

# --- Serve the challenge binary over plain HTTP on 7702 ----------------
cd /opt/challenge && python3 -m http.server 7702 --bind 0.0.0.0 &

echo "[*] coreburnd starting on :7602 (challenge files on :7702)"
cd /opt/run
exec su -s /bin/bash svc_coreburn -c "exec /opt/coreburnd"
