# VM / OVA -- coreburnd (beginner/retlibc build)

Guest OS: **Ubuntu Server 24.04 LTS** (official cloud image), via
QEMU/KVM + cloud-init (NoCloud). Native build -- coreburnd is
compiled from the same `coreburnd.c` this box's own Dockerfile
compiles, with the exact same NX-only mitigation flags, run as a
systemd service instead of a container process.

Flags are **static**, baked in once at provisioning time from a fixed
release secret (not a per-deployment secret like the Docker build
uses) -- every copy of the exported OVA has the same flags. The
release secret itself is never committed; `organizer/release-secret.txt`
(gitignored) holds it, and `organizer/verify.py` uses it to check
submissions.

Same as the noob tier, there is **no SSH foothold** here at all -- the
only way into `svc_coreburn` is the exploit's own spawned shell, same
as the Docker build. The `ctfbuilder` SSH account exists purely for
build/provisioning/verification and is never handed to players.

## Layout

```
vm/
    images/            base cloud image (symlinked to the shared
                       _shared-vm-cache base image, gitignored)
    cloud-init/        user-data.yaml, meta-data.yaml, network-config.yaml
                       (committed -- this IS the reproducible setup)
    seed/              generated cloud-init seed.img (gitignored)
    disks/             the VM's writable qcow2 disk (gitignored, large)
    keys/              build-only SSH keypair (gitignored -- never shared
                       with players; regenerate your own if rebuilding)
    scripts/
        box.sh                full build in one command (create -> boot
                               -> provision -> verify -> export -> OVA)
        create-disk.sh         build the disk + seed from the base image
        boot-vm.sh             start the VM (host-only networking)
        stop-vm.sh             clean shutdown
        provision.sh           (host) deploy the challenge via SSH
        remote-provision.sh    (runs inside the VM) compiles coreburnd.c
                               and sets up the OS-level foothold chain --
                               a direct translation of docker/entrypoint.sh
        guest-exploit.py        (runs inside the VM) the real ret2libc
                               exploit, same logic as docker/exploit_test.py
                               -- reads gadget/string/PLT addresses out of
                               the guest's own /opt/coreburnd with objdump
        verify.sh               proves all 10 flags work, over SSH
        export-vm.sh            snapshot + flatten to a standalone qcow2
        export-ova.sh           package that into a standard OVA
```

## Build from source

```
cd vm
# put ubuntu-24.04-server-cloudimg-amd64.img in images/ first
# put your own ed25519 keypair in keys/ctfbuilder_ed25519[.pub],
# and reference the .pub in cloud-init/user-data.yaml
# generate a release secret: openssl rand -hex 32 > ../organizer/release-secret.txt
./scripts/box.sh
```

Or run the individual steps by hand (same sequence `box.sh` runs):
`create-disk.sh` -> `boot-vm.sh` -> `provision.sh` -> `verify.sh` ->
`export-vm.sh` -> `export-ova.sh`.

Before committing or uploading, run `../scripts/check-flag-leak.sh`
from the repo root to confirm no real flag value ever landed in the
tracked source tree.

## Using the pre-built OVA

Download the `.ova` from this repo's Releases page, then File > Import
Appliance in VirtualBox (or Open in VMware Workstation/Fusion). Power
it on and wait for boot (a minute or so) -- everything is already set
up, nothing to configure. Find its IP (depends on your chosen
networking mode) and connect to coreburnd on port 7602 (challenge
binary download on 7702).

**This is an intentionally vulnerable machine. Import it only on an
isolated network.**
