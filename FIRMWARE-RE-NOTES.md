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

## Lounge login: recovered pipeline (verified)

The `CredentialObject` is produced by `portal_encryption.c` as:

```
CredentialObject = base64( Blowfish_ECB( key, plaintext ) )
```

- **Blowfish** (`ilibblowfish.c`): key schedule `0x101206b4` is textbook
  `Blowfish_Init`; the P-array (`0x1017f648`, 18 words) and S-boxes
  (`0x1017f690`, 4×256) are the **canonical Blowfish constants**. 64-bit block,
  16 rounds. Verified: `lounge_crypto.py --selftest` reproduces the published
  test vector `4ef997456198dd78` from the exact tables in this ELF.
- **base64**: length calc `0x1011fec8`, encoder `0x1011ff04`.
- **Credential core**: `0x100ba740` = `Blowfish_Init(ctx,key)` + encrypt;
  `0x100ba7d4` wraps it and base64-encodes. 96/104-byte payloads = 12/13 blocks.

### Is the key per-device, common, or the MAC?
- **Not a fixed constant in the image.** The embedded constants (`"NA"`,
  the 40-byte blob at `0x10177267`, the ASCII key `"overcautiousness"` at
  `0x10177290`) do **not** decrypt the captured credential
  (`try_key_derivation.py` checks this, as do straight-MAC and MAC+PV keys).
- **Deterministic, derived at runtime.** `0x100a8f00` (called at `0x100a926c`
  from the portal setup) combines those fixed seeds with a per-device identity
  string at `state+0x6c4` (populated from the stored portal record at
  `0x100a78d4`) and writes results to `state+0x1718` (key) / `+0x173c` (len).
  `xlogin` (`0x100b5ab0`) then uses that as the Blowfish key. The transform
  uses XTEA (`0x1011c0a8`, decrypt-flag, over `"overcautiousness"`) and
  Blowfish (`0x1012019c`, `"NA"`-seeded), both verified elsewhere in this file.
- **Verdict:** the key is a *deterministic function of a per-device value*
  (identity string ~ MAC/serial), so it is **per-device rather than a single
  global constant**, and it is **not simply the MAC** (tested). Confirming the
  exact input would need to execute `0x100a8f00` with the device's value
  (emulation) or read the radio's storage.

**Bottom line:** the *algorithm* is fully known; the credential key is a
device-specific derived value, not a constant and not directly capturable.

### Can we capture/derive the key from traffic to our own server?
No. The Blowfish key is never transmitted:
- `X_Login` sends only `CredentialObject` (ciphertext), `pure:MAC`, `pure:PV`.
- `pure:PV` is a **client-generated** session value (it changes between the two
  logins: `221Nd` → `231Nd`; the format string shows it is appended client-side),
  not a server seed.
- The server→radio reply is the 64-char `pure:Response` and an `sdata` cookie.
  The device's credential key is set up by `0x100a8f00` from local data, not
  from these replies.

A server we control only ever sees ciphertext plus `MAC`/`PV`. Recovering the
key needs the device's stored input (emulation of `0x100a8f00`, or reading the
radio's flash), not the wire. This does **not** hinder operation: our server
only echoes the two handshake replies, which it already does.

### Device key vs. server key (the two-phase handshake)
- Phase 1 (128-char cred) → server replies with the 64-char key
  (`k+suO3…TS`, 48 raw bytes = Blowfish context size).
- Phase 2 (140-char cred) → empty OK + `sdata` session cookie.
A working server only needs to echo these (as `pure_lounge_server.py` does); it
does not need the device key. Recovering the *device* key would require reading
the radio's NVS (flash), which is out of scope for the network-only approach.

### Secondary crypto (not on the login path)
- **XTEA** in `ImaginationKLkey` code: encrypt `0x1011c304`, decrypt
  `0x1011c268`, driver `0x1011c0a8` (32 rounds, delta `0x9E3779B9`, big-endian
  key words). Used by the firmware-upgrade/validation path, not the Lounge
  credential. Implemented + round-trip tested in `lounge_crypto.py`.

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
