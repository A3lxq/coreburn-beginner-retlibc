# Fenwick Systems -- coreburnd (beginner/retlibc build)

![banner](banner.jpeg)

**Difficulty: Beginner tier.** The second box of **Coreburn**, an
8-tier binary-exploitation/pwn ladder -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, auditing "Fenwick Systems," a legacy C-services vendor that
never modernized, one network service per tier, mitigations toggled
on deliberately as the ladder climbs.

This box: the same `coreburnd` stack buffer overflow as the noob tier,
now rebuilt with **NX** -- the stack is no longer executable, so
shellcode-on-the-stack doesn't run anymore. The fix is ret2libc:
overflow the return address into a small ROP chain that calls
`system()` with a ready-made interactive-shell command, no shellcode
needed at all. 10 real scoring flags, no decoys.

**Mitigations compiled into this build:** NX only. `-fno-stack-protector
-no-pie` (no `-z execstack` this time). No canary, no PIE. Verify for
yourself with `readelf -l` against the downloaded binary -- `GNU_STACK`
should show `RW`, not `RWE`.

**Why there's no `LEAK` command on this tier:** this binary is still
non-PIE, so its own code and data never move, regardless of kernel
ASLR. Every address the intended exploit needs -- a `pop rdi; ret`
gadget, a ready-made shell command string, `system@plt` -- is static
and readable straight off the downloaded binary with `objdump`. The
noob tier's `LEAK` command handed over a runtime stack address because
that tier's lesson genuinely needed one and the platform's seccomp
profile won't allow disabling kernel ASLR to get it any other way; this
tier's lesson doesn't need a leak in the first place, so there isn't
one to hand over.

**A note on the gadget:** `pop_rdi_gadget` is a tiny, deliberately
included function -- not something hiding in CRT startup code you have
to go hunting for. The lesson here is building and chaining a ROP
payload against a non-PIE binary, not gadget archaeology; that shows up
in later tiers instead.

> "NX finally landed on this one after the noob-tier incident report.
> Canary and PIE are still on the backlog. Someone will fix that
> before it reaches the field. Someone always says that." — see
> [`STORY.md`](STORY.md) for the full case file.

## The service

Connect with `nc <host> <port>`. Commands:

- `HELP` -- usage text.
- `ECHO <len>\n<len raw bytes>` -- echoes back up to 64 bytes of
  whatever you send into a fixed 64-byte stack buffer. `<len>` is not
  bounds-checked against that 64-byte buffer -- send more, and the rest
  keeps writing past it, same bug as the noob tier.

The compiled service binary (with your deployment's own flag 2 already
patched in, same as every box in this universe) is downloadable
read-only from the second exposed port, e.g. `GET /coreburnd`, so you
can disassemble it offline before touching the live service.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/coreburnd.c`, `docker/entrypoint.sh`,
the per-team `CTF_SECRET`/HMAC flag scheme) which the orchestrator
pulls in as a git submodule under its own
`boxes-src/coreburn-beginner-retlibc/`.

To build and run it standalone for testing (from this repo's root):
```bash
docker build -t ctf-boxes/coreburn-beginner-retlibc:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 7602:7602 -p 7702:7702 \
    ctf-boxes/coreburn-beginner-retlibc:latest
```

`docker/exploit_test.py <port> <path-to-downloaded-binary>` is a
reference solve script exercising the full intended exploit path
(download binary → read gadget/string/PLT addresses with `objdump` →
RIP-control checkpoint → ret2libc shell → OS-foothold chain) end to
end against a running instance -- useful both to verify a deployment
and as a worked example if you get stuck. It never hardcodes an
address; it parses them from whatever binary you point it at, same as
you'd do by hand.

You'll need basic `objdump` comfort and an understanding of the
x86-64 calling convention (why `pop rdi; ret` sets up an argument, and
why one extra `ret`-only gadget before the final call fixes a 16-byte
stack-alignment fault inside `system()`) for this tier.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
