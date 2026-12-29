#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: compiles the same
# coreburnd.c this box's own Docker build compiles, with the EXACT
# same compile flags (NX only), no Docker anywhere -- a direct
# translation of docker/entrypoint.sh. Idempotent.
#
# Flags are STATIC (same convention as every other VM on this
# platform): derived once from a fixed release secret at provisioning
# time, baked into this image -- not per-deployment-secret like the
# Docker build. Reuses the box's own real flags/generate_flags.py
# verbatim (scp'd in by provision.sh), so there's exactly one place
# the HMAC formula lives, not two.
#
# Same as the noob tier, the OS-foothold chain here is reached
# ENTIRELY through the pwn exploit's own spawned shell, never via SSH
# -- so svc_coreburn gets no password and no SSH key of its own.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"
FLAG_PREFIX="${FLAG_PREFIX:-HLC}"
export FLAG_PREFIX

flag() { python3 /tmp/generate_flags.py "$1"; }

echo "[*] Initializing Fenwick Systems coreburnd unit (beginner/retlibc)..."

echo "== Compiling coreburnd (same flags as the Docker build: NX only) =="
sudo gcc -O0 -fno-stack-protector -no-pie -o /opt/coreburnd /tmp/coreburnd.c -lssl -lcrypto
sudo chmod 755 /opt/coreburnd

echo "== Binary-patching flag 2 into the compiled coreburnd =="
sudo python3 - "$(flag 2)" <<'PYEOF'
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
sudo chmod 755 /opt/coreburnd

echo "== Public challenge-file copy (served read-only over HTTP, same as the Docker build) =="
sudo mkdir -p /opt/challenge
sudo cp /opt/coreburnd /opt/challenge/coreburnd
sudo chmod 644 /opt/challenge/coreburnd
sudo chmod 755 /opt/challenge

echo "== svc_coreburn account (service account only -- no password, no SSH key; the only way in is the exploit itself) =="
sudo id -u svc_coreburn >/dev/null 2>&1 || sudo useradd -m -s /bin/bash -d /home/svc_coreburn svc_coreburn
sudo passwd -l svc_coreburn >/dev/null

HOME_DIR="/home/svc_coreburn"

echo "== Flag 4: dropped in the service's own CWD, readable the instant the exploit spawns a shell =="
sudo mkdir -p /opt/run
flag 4 | sudo tee /opt/run/exploit_confirmed.txt >/dev/null
sudo chown svc_coreburn:svc_coreburn /opt/run/exploit_confirmed.txt
sudo chmod 644 /opt/run/exploit_confirmed.txt

echo "== Flag 5: home dir =="
flag 5 | sudo tee "$HOME_DIR/user.txt" >/dev/null
sudo chmod 600 "$HOME_DIR/user.txt"

echo "== Flag 6: privesc hint (SUID find -- classic GTFOBins target) =="
sudo tee "$HOME_DIR/notes.txt" >/dev/null <<EOF
Fenwick field-logging box, decommission list item #4b:

- coreburnd on this unit was patched for NX after the last incident.
  Canary and PIE are still backlogged.
- Ops left 'find' SUID root on this unit years ago for a log-rotation
  script that's since been retired. Never got cleaned up.

Flag 6: $(flag 6)
EOF
sudo chown -R svc_coreburn:svc_coreburn "$HOME_DIR"
sudo chmod 644 "$HOME_DIR/notes.txt"

echo "== SUID find: the actual privesc vector =="
sudo chmod u+s /usr/bin/find

echo "== Flag 7: discovery token =="
sudo mkdir -p /root
sudo tee /root/.suid_find_token >/dev/null <<EOF
Flag 7 (you found the SUID bit on /usr/bin/find -- now use it): $(flag 7)
EOF
sudo chmod 644 /root/.suid_find_token

echo "== Flag 8: reachable only once find's SUID bit is actually used =="
sudo tee /root/escalated.txt >/dev/null <<EOF
Flag 8: $(flag 8)
EOF
sudo chmod 600 /root/escalated.txt

echo "== Flag 9: root audit note =="
sudo tee /root/audit_notes.txt >/dev/null <<EOF
Fenwick Systems coreburnd audit, unit 2 of 8. NX finally landed on this
one after the noob-tier incident report. Canary and PIE are still on
the backlog. Someone will fix that before it reaches the field. Someone
always says that.

Flag 9: $(flag 9)
EOF
sudo chmod 600 /root/audit_notes.txt

echo "== Flag 10: final root flag =="
flag 10 | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== systemd unit for the challenge-file HTTP server =="
sudo tee /etc/systemd/system/coreburn-challenge.service >/dev/null <<'EOF'
[Unit]
Description=Coreburn challenge-binary download server
After=network.target

[Service]
WorkingDirectory=/opt/challenge
ExecStart=/usr/bin/python3 -m http.server 7702 --bind 0.0.0.0
Restart=always
User=nobody

[Install]
WantedBy=multi-user.target
EOF

echo "== systemd unit for coreburnd (runs unprivileged as svc_coreburn, same as the Docker build) =="
sudo tee /etc/systemd/system/coreburnd.service >/dev/null <<EOF
[Unit]
Description=Fenwick Systems coreburnd (beginner/retlibc build)
After=network.target

[Service]
Environment=CTF_SECRET=${RELEASE_SECRET}
Environment=FLAG_PREFIX=${FLAG_PREFIX}
WorkingDirectory=/opt/run
ExecStart=/opt/coreburnd
Restart=always
User=svc_coreburn

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable coreburn-challenge coreburnd
sudo systemctl restart coreburn-challenge coreburnd

echo "Done."
