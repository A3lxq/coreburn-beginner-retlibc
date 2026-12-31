#!/usr/bin/env python3
"""
Deterministic per-deployment flag generator for coreburn-beginner-retlibc.

Flags are HMAC-SHA256(secret, "<box_id>:<flag_number>"), truncated to 10 hex
chars, wrapped as FLAG_PREFIX{...} (default "HLC") -- same scheme every other box uses.
"""
import hmac
import hashlib
import os
import sys

BOX_ID = "coreburn-beginner-retlibc"
FLAG_PREFIX = os.environ.get("FLAG_PREFIX", "HLC")


def flag_for(n: int, secret: str) -> str:
    digest = hmac.new(secret.encode(), f"{BOX_ID}:{n}".encode(), hashlib.sha256).hexdigest()
    # Flag 2 is binary-patched into coreburnd at a fixed-size compiled
    # placeholder ("HLC{XXXXXXXXXX}", exactly 15 bytes) -- entrypoint.sh
    # does a raw byte-for-byte replace, which corrupts the ELF (shifts
    # every later file offset) if the replacement isn't the same
    # length. A per-game FLAG_PREFIX other than "HLC" would do exactly
    # that, so flag 2 always uses "HLC" regardless of FLAG_PREFIX --
    # ctf-platform's own verification (app/flags.py) mirrors this same
    # override so a real submission still validates.
    prefix = "HLC" if n == 2 else FLAG_PREFIX
    return f"{prefix}{{{digest[:10]}}}"


if __name__ == "__main__":
    secret = os.environ.get("CTF_SECRET")
    if not secret:
        print("CTF_SECRET not set", file=sys.stderr)
        sys.exit(1)
    if len(sys.argv) != 2:
        print("usage: generate_flags.py <n>", file=sys.stderr)
        sys.exit(1)
    print(flag_for(int(sys.argv[1]), secret))
