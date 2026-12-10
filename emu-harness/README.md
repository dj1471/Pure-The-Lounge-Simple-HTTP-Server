# META emulation harness

Runs conwy.app.elf routine `0x100a8f00` (the portal key derivation) directly,
to recover the Lounge credential key. Verified result:
`out_key = "super secret key 54321 pure 2007"`, `out2 = "50501212"`,
**constant for every device**.

## One-time: build qemu-meta (user-mode META emulator)
```
git clone -b meta-v1.3.1 https://github.com/img-meta/qemu
# build in an old-glibc-container; patches needed for modern toolchains:
#  - user-exec.c: add _GNU_SOURCE; use ucontext_t instead of struct ucontext
#  - linux-user/strace.c: #include <sys/sysmacros.h>
#  - linux-user/syscall.c: drop the local _syscall0(int,gettid) (glibc provides it)
```
(An exact container recipe was used during development; see FIRMWARE-RE-NOTES.md.)

## Build & run the harness
```
python3 make_harness.py          # extracts seg0/seg1, patches internal malloc, links
qemu-meta harness                 # prints the derived key
```

The harness links conwy's two PT_LOAD segments at their original VAs, patches
the internal allocator `0x1009191c` and the `memcpy` GOT slot to small local
stubs, sets up a stack, and calls `0x100a8f00` with the serial number.

## Encrypt harness (`encrypt.s` -> `enc2`)
Runs the firmware's Blowfish credential core directly
(`0x1012019c` init, `0x10120294` pad, `0x10120304`/`0x10120970` encrypt) on
`"0123456789abcdef"` with the recovered key, and prints the ciphertext. This
confirmed the mode is **Blowfish-CBC with a zero IV** — the output
`903d37b23298eed847aee9851e23cf9c` is reproduced exactly by
`lounge_crypto.Blowfish(b"super secret key 54321 pure 2007").encrypt_cbc(...)`.
