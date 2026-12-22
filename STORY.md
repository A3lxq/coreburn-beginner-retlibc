# Case File 2: coreburnd, patched

The noob-tier report landed on somebody's desk and, for once, got
acted on -- partially. A ticket got filed, a rebuild got scheduled, and
`coreburnd` came back with `-z execstack` quietly dropped from the
build flags. No canary. No PIE. Just NX, bolted on because it was the
cheapest line item on the list, and closed out as "mitigated."

Dax Oyelaran gets the same binary back a few weeks later for the
follow-up audit. The stack segment really is `RW` now, not `RWE` --
that part of the fix is real. The overflow itself never moved. `ECHO`
still copies however much you tell it to into the same fixed buffer,
no bounds check, same as before.

What's different is what happens after the crash. Shellcode on the
stack just segfaults now -- no more free ride. But the binary is still
non-PIE: every address it owns, including a conveniently unused
`system()` reference nobody noticed get linked in, sits exactly where
`objdump` says it does, every single boot, forever. Dax doesn't need a
leak. He doesn't even need the stack to run code anymore. He just
needs libc to run it for him.

The fix closed one door. It didn't ask why the house had so many of
them to begin with.
