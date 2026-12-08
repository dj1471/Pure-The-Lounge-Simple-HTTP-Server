# Reverse-engineering notes: `conwy.app.elf` (Pure Siesta Flow Lounge app)

> **TL;DR — the "impossible to disassemble" problem is solved.** The binary is
> an **Imagination META** userland app (`EM_METAG`). GNU binutils has a
> first-class META disassembler. Patch the stale `e_machine` field and
> `metag-linux-gnu-objdump` decodes it perfectly, including the DaOpPaMe DSP
> templates. Reproduce with `./disas-conwy.sh`, then `python3 lounge_re_funcs.py`.

## Firmware identity (verified)
- ELF32 LE, interpreter `/lib/ld-uClibc.so.0`, entry `0x1000a6c0`.
- Header `e_machine = 0x005f` is a **stale/legacy** value. The code is **META**:
  - kernel modules in the same firmware are `metag-linux-*.o` (Chorus 2),
  - the OS is `QF/Linux 2.1.0` (a META Linux port), busybox 1.2.1,
  - `file fortune-box` style META binaries share the same `/lib/ld-uClibc.so.0`.
- `EM_METAG` in modern binutils is **174 (0xae)**. The dump tells the whole story:
  `MOVT`/`ADD` address materialisation, `MSETL [A0StP++]` prologues,
  `CALLR D1RtP,<addr>` calls, `MOV PC,D1RtP` epilogues — classic META.

> Corrects the old README claim that this is "AlphaMosaic VideoCore / META122
> with nearly unknown architecture". It is META, and it is well tooled.

## Tooling (all publicly available)
| Need | Tool |
|------|------|
| Disassemble | `metag-linux-gnu-objdump` (binutils; contributed by Imagination) |
| Package | Fedora `binutils-metag-linux-gnu` (podman one-liner in `disas-conwy.sh`) |
| Source | `opcodes/metag-dis.c`, `include/opcode/metag.h` in binutils |
| Emulator | `qemu-system-meta` exists; `fortune-box` writeup shows META pwn/ABI |

What does **not** help: capstone (no META backend), `objdump` with the original
`0x5f` (reports "architecture UNKNOWN"), and the `openVC02` /dual disassembler
(it decodes the *iPod* VideoCore firmware, a different machine entirely).

## Located routines (login / crypto)
`python3 lounge_re_funcs.py` cross-references the canonical META address build
(`MOVT Rn,#hi ; ADD Rn,Rn,#lo`) against the target strings:

| Symbol/string | VA | Code that builds it |
|---------------|----|---------------------|
| `../xlogin.c` | `0x10177bb8` | `0x100b5894` … `0x100b5e34` |
| `action=X_Login&...` | `0x10177bc4` | `0x100b5b78`, `0x100b5cd8`, `0x100b5e34` |
| `../portal_encryption.c` | `0x101783f0` | `0x100ba780` … `0x100bb150` |
| `../key_encoder.c` | `0x1017b7a8` | `0x1011a394` |
| `ImaginationKLkey` | `0x1017d7f4` | `0x1011c3ac` |
| `../ilibblowfish.c` | `0x1017f634` | `0x101201d0` … `0x10120470` |

The credential is base64: 128 chars → 96 bytes, 140 chars → 104 bytes; the server
key is 64 chars → 48 bytes (Blowfish key-schedule size). The relevant Blowfish /
`portal_encryption` logic now resides in readable META code in `conwy.dis`.

## Does anyone else solve this?
- The **Lounge protocol itself** (radio.thelounge.com) has no public write-up of
  the login cryptography; only the HTTP/XML framing (this repo + the pcap).
- The **Frontier Silicon** ecosystem (`fsapi-tools`, `frontier-silicon-firmwares`,
  `Radio-API`, `fairable`) covers the *later airable/UNDOK* stack (META/MEOS with
  an HTTPS API), not this older Pure `conwy` app. That stack is fully documented
  if we ever want the FSAPI side.
- No one appears to have disassembled `conwy.app.elf`; the cause was the
  mistaken "VideoCore / unknown arch" assumption, now corrected.

## Historical DFU/firmware notes (from fwhacking blog)
`Siesta_Flow_v1.6.dfu` layout: `NVS1, LDRS, LDLK, LDLZ, LKGZ, SQFS (squashfs v3),
FREE, DFUSIG(16)`. Kernel modules confirm `metag-linux-*` + Chorus 2 GPIO/I2C/LCD.
Upstream full firmware implies a **signed** `.dfu` only — so a custom image still
needs signature work, but *inspection* is unblocked.
