# Pure "The Lounge" — local replacement service (and firmware notes)

## Introduction
This project replaces Pure's "The Lounge" portal for Pure Siesta Flow (and
other Pure Wi-Fi radios like Evoke) with a self-hosted local service, after
Pure shut the portal down on 9 May 2023.

Two things live here:

1. **`pure_lounge_server.py`** — a hardened, self-contained replacement for the
   original `2023-05-03-pure-server.py`. It answers only what the radio asks
   *it* to answer, keeps internet radio + the alarm-clock "Lounge" source
   working, and switches off the obsolete adverts / shop / track-purchase /
   telemetry behaviour locally.
2. **Notes on the firmware** — what `conwy.app.elf` actually is, why it cannot
   be replaced with custom firmware, and the direction of the reverse
   engineering on the login key.

## Status
The original server is stuck on `pure:CredentialObject`: the radio computes a
client proof (128 chars → then 140 chars) and the portal replies with a
64-char session key. Our emulator does **not need** to reproduce that
cryptography to be useful: it answers both phases and the radio proceeds
(see the pcap). Understanding the derivation is still the open RE task; see
"Reverse engineering the login" below.

### Firmware facts (corrected from earlier notes)
`conwy.app.elf` is an **Imagination META** userland app (dynamically linked,
uClibc, interpreter `/lib/ld-uClibc.so.0`, entry `0x1000a6c0`). The ELF header's
`e_machine = 0x5f` is a stale value; the real ISA is **`EM_METAG`**. This matters
because GNU binutils ships a full META disassembler, so the binary is fully
disassemblable — see `disas-conwy.sh` and `FIRMWARE-RE-NOTES.md`.

Relevant strings present (VAs; offsets differ because these are section addresses):

| Address     | String |
|-------------|--------|
| `0x10177bc4`| `action=X_Login&pure:CredentialObject=%s&pure:MAC=%s&pure:PV=%s` |
| `0x10177bb8`| `../xlogin.c` |
| `0x101783f0`| `../portal_encryption.c` |
| `0x1017b7a8`| `../key_encoder.c` |
| `0x1017d7f4`| `ImaginationKLkey` (followed at `0x1017d805` by `1234567890abcdef`) |
| `0x1017f634`| `../ilibblowfish.c` |

Library source markers name the login path precisely:
`../portal_encryption.c`, `../key_encoder.c`, `../shaft_encoder.c`,
`../xlogin.c`, `../xregisterdevice.c`, `../xregisteruser.c`,
`../mscp_http_soap.c`.

The radio is **on the LAN** (`192.168.0.151`, MAC `00:21:e8:87:d6:3d`) with no
open TCP/UDP ports — so from the network its only attack surface is its
*outbound* client traffic, which is what this server side controls.

## Why we are not replacing the firmware
We cannot flash custom firmware on this unit:
- The radio runs a signed, stripped META/uClibc userland; a public **code**
  toolchain for META exists, but there is no public flash access path and no
  way to produce a valid image.
- The only code update path is Pure/Frontier's **signed** network or `.dfu`
  upgrade; producing a valid image needs their signing keys.
- No serial/UART or open service is exposed (see "Status" in the original notes).

The binary *is* now fully disassemblable (META + GNU binutils), so the protocol
and any locally-enforced behaviour can be understood precisely — but the device
still only accepts signed images. What *is* fully controllable is everything the
radio talks to. That is where we disable obsolete functionality and raise
security: **make the radio a strictly local device**. The server below is the
replacement service layer; keep the radio's remaining internet reachability
closed at the router (below).

## Procedure of the Siesta Flow to play an internet radio stream

The pcap shows the real sequence (more complete than the earlier notes):

1. DNS `radio.thelounge.com` → `radio.flowworld.com` → an IP.
2. `POST /radioportal/content.cds` with `action=X_Login`, a **128-char**
   `pure:CredentialObject`, `pure:MAC`, `pure:PV`.
   Reply: `X_LoginResponse` containing a 64-char `pure:Response` session key.
3. A second `X_Login` with a **140-char** `pure:CredentialObject`.
   Reply: empty `X_LoginResponse` plus a `Set-Cookie: sdata=<...>` session.
4. Then GETs to the same host: `GetSystemUpdateID`, `X_GetNameList`,
   `X_GetInfo` (server time + `ConfigData` with advert/editorial URLs),
   `GetTime`, `X_DMDUserInfo`, `X_GetUserInfo`, `Browse`.
5. DNS `p.flowlive.com`, `GET /r/27/84/8427.m3u`, then the stream URL inside
   the m3u is played.

### Hourly wakeup / login acceptance (why the radio retries forever)
Every hour the radio wakes, joins Wi-Fi and replays the login. The firmware only
considers login **successful** when the reply to the phase-2 `X_Login` contains
**both** an `X_LoginResponse` and a `Set-Cookie` header (checked at
`0x100b574c`/`0x100b600c`). If the cookie header is missing it sets an error
state (value `6`) and retries in a tight loop, hammering the network.

The replacement server therefore always sends `Set-Cookie: sdata=…` on the
phase-2 reply, returns `<Id>…</Id>` (not `<pure:Id>`) for `GetSystemUpdateID`,
and returns the plain-text `time=DD/MM/YYYY HH:MM:SS±HH:MM` body (as
`text/html`) for `GetTime` — matching the captured portal byte-for-byte where it
matters. It also tolerates the radio closing sockets mid-reply, so ordinary
client resets no longer produce tracebacks.

**Timezone:** the radio sends `Timezone=<Area/City>` in the `GetTime` request and
parses the reply with `strptime("%d/%m/%Y%n%H:%M:%S")` — it ignores the `±HH:MM`
suffix and applies its own TZ separately (`0x100b721c`, `setenv`). So the offset
is cosmetic; what matters is the local wall-clock in the requested zone. The
server therefore renders the time in the **radio's requested timezone** via
`zoneinfo` (the pcap's `+02:00` was just the original tester's Berlin zone), and
falls back to server-local for an unknown zone.

`pure_lounge_server.py` answers all of step 2–4 locally and serves a local
m3u/asx (step 5) — with none of the third-party endpoints from `ConfigData`.

### Online firmware update — disabled by design
The firmware has **no separate update server**: the check runs through the same
portal (`X_GetSoftwareUpgradeList` with `pure:SwBuild=…`, plus an empty
`<pure:SoftwareUpgrades />` field in `X_GetInfo`). `xsoftwareupgrade.c` only
downloads when the reply contains a `<SoftwareUpgrade>` entry with
`InternalBuild`/`BuildNumber`/`Version`/`Url` (the image would land in
`/tmpramfs/dfuimage` and still require a **signed** `.dfu`).

The replacement server therefore returns an **empty** upgrade list and
`<pure:SoftwareUpgrades />`, i.e. "no update available". The radio never tries
to download anything, so it can't pull firmware from a dead/unknown host, and
can't be fed an unsigned image. This is the safe answer and does not trigger
the retry loop.

## Requirements
- Redirect, on your router, the Pure hostnames to this server's LAN IP.
  The original notes used LANCOM and `192.168.0.123`; this machine's LAN
  address is `192.168.0.10`. Map at least:
  - `radio.thelounge.com`
  - `radio.flowworld.com` (also listed so the CNAME target is covered)
  - `p.flowlive.com`
  - `media.thelounge.com`, `i.img.co`, `r.pure.com`, `new.thelounge.com`,
    `connect.pure.com`, `www.thelounge.com`, `www.pure.com` (answered blank)
- Block the radio from reaching the internet directly (firewall/DNS pin-hole)
  so nothing beyond this server is contacted. Example LANCOM:
  ```
  cd /Setup/DNS/DNS-List
  add radio.thelounge.com 0 192.168.0.10
  add radio.flowworld.com 0 192.168.0.10
  add p.flowlive.com 0 192.168.0.10
  ```
- Python 3.9+ (standard library only). Port 80 needs root.

## Usage

```bash
# Serve the radio on the LAN (binds explicitly; default is loopback only)
sudo python3 pure_lounge_server.py --host 192.168.0.10 \
    --radio-url http://192.168.0.10:8000/live.mp3 --stream-name "Local FM"

# Non-root test on a high port
python3 pure_lounge_server.py --port 8080 --radio-url http://example:8000/x.mp3 -v
```

| Option | Default | Description |
|--------|---------|-------------|
| `--host` | `127.0.0.1` | Bind address. Loopback by default; use the LAN IP (or `0.0.0.0`) to serve the radio |
| `--port` | `80` | Listen port |
| `--radio-url` | `http://127.0.0.1:8000/live.mp3` | Stream the radio should play |
| `--stream-name` | `Local Internet Radio` | Station title |
| `--debug`, `-d` (alias `-v`) | off | Detailed debug output: raw requests, headers, response bodies, credential plaintext |

By default the log shows **one readable line per request** so you can follow
what the radio is doing, e.g.:

```
22:05:45  login phase 2 (140-char credential) -> establishing session
22:05:45  192.168.0.151 POST /radioportal/content.cds -> 200  [X_Login handshake]
22:05:45  192.168.0.151 GET  /radioportal/content.cds -> 200  [GetSystemUpdateID (check whether the portal data changed)]
22:05:45  192.168.0.151 GET  /radioportal/simple.cds  -> 200  [clock sync (GetTime)]
22:05:45  192.168.0.151 GET  /r/27/84/8427.m3u         -> 200  [request playlist (m3u)]
```

Use `--debug` if something isn't working: it adds the full request line,
headers, the response body, and the decrypted credential.

### What it changes vs the old server
- **Self-contained:** every answer is generated locally. The old portal's advert,
  editorial, shop, track-purchase, album-art and shortlink endpoints are either
  removed from `X_GetInfo` or answered blank — the radio never reaches them.
- **Privacy:** the radio's MAC is neither logged nor stored (the old script logged
  the full credential and thus the MAC). `X_DMDUserInfo` returns no account data;
  purchase/top-up actions are acknowledged without any transaction.
- **Hardened HTTP:** `Host` allow-list (`421` for anything else), request body cap
  (64 KiB → `413`), socket timeouts, `Cache-Control: no-store`, `nosniff`,
  `HttpOnly` session cookie, no directory traversal (every path maps to a fixed
  response, never to a file), loopback bind by default, clean SIGINT/SIGTERM.
- **Tests:** `python3 -m unittest -v test_pure_lounge_server.py` replays the pcap
  request shapes (15 tests).

## Reverse engineering the login
Goal: recover how the radio derives the 128/140-char `CredentialObject` and the
64-char server key, so the handshake can be fully owned (and to document the
Blowfish use).

**Status: the hard blocker — disassembly — is solved.** `conwy.app.elf` is a
META binary; patching the stale ELF `e_machine` to `EM_METAG` (0xae) lets GNU
`metag-linux-gnu-objdump` decode it fully:

```bash
./disas-conwy.sh            # patches a copy, writes conwy.dis (~307k insns, via podman fedora)
python3 lounge_re_funcs.py  # lists the login/crypto routines by string xref
```

`lounge_re_funcs.py` locates, e.g.:

| Routine | VA range |
|---------|----------|
| `xlogin.c` request builders | `0x100b5894` … |
| `portal_encryption.c` (credential/key) | `0x100ba780` … `0x100bb150` |
| `key_encoder.c` | `0x1011a394` |
| `ImaginationKLkey` use | `0x1011c3ac` |
| `ilibblowfish.c` | `0x101201d0` … `0x10120470` |

Known from the capture/strings: credential is base64 (128→96 B, 140→104 B),
server key 64→48 B. The remaining work is now ordinary code reading of those
routines in `conwy.dis`, not tooling.

### Recovered Lounge credential pipeline
`CredentialObject = base64(Blowfish_CBC(key, plaintext))`:
- **Blowfish** — canonical tables in the ELF; key schedule is textbook
  `Blowfish_Init`. `lounge_crypto.py --selftest` reproduces the published test
  vector from the exact embedded tables.
- **base64** — `0x1011fec8`/`0x1011ff04`.
- **key** — a **global constant**, recovered by running `0x100a8f00` under the
  META user-mode emulator (`emu-harness/`):

  ```
  out_key (Blowfish key, 32 bytes) = "super secret key 54321 pure 2007"
  out2    (8 bytes)                = "50501212"
  ```

  The string is decoded at runtime from the embedded seed using the ASCII key
  `"overcautiousness"`; it is identical for every serial number (verified with
  two different serials). The serial only locates the portal record; it is not
  the key.

So the algorithm and the key are both fully known, and the key is **not**
per-device. The cipher mode is **Blowfish-CBC** with a zero IV, verified against
the firmware's own encrypt core under the emulator. `pure_lounge_server.py`
uses `lounge_crypto` + the recovered key to decode incoming credentials
(diagnostic logging); it still only needs to echo the two handshake replies to
keep the radio working.

The "ImaginationKLkey" XTEA code (`0x1011c304`/`0x1011c268`) is on the
firmware-upgrade path, not the login path; it is implemented and round-trip
tested in `lounge_crypto.py`.

The server already operates as a faithful *black-box* replacement regardless,
so the radio keeps working and stays local while this analysis continues.

## Files
- `pure_lounge_server.py` — hardened replacement service.
- `test_pure_lounge_server.py` — tests replaying the captured traffic.
- `disas-conwy.sh` — reproducible META disassembly of `conwy.app.elf`.
- `lounge_re_funcs.py` — find the login/crypto routines in `conwy.dis`.
- `lounge_crypto.py` — verified Blowfish + XTEA primitives (`--selftest`).
- `test_lounge_crypto.py` — tests for those primitives.
- `emu-harness/` — META user-mode emulator harness that runs `0x100a8f00` and
  recovers the credential key (see its README).
- `derive_portal_key.py`, `try_key_derivation.py` — exploratory key-derivation
  scripts kept for the record.
- `conwy_scan.py` — string/VA lookup helpers; `test_conwy_scan.py` — its tests.
- `FIRMWARE-RE-NOTES.md` — firmware identity, tooling and located routines.
- `2023-05-03-pure-server.py` — original emulator (kept for history).
- `Siesta-Flow-after-coldboot-play-lounge.pcap` — capture of the radio talking to
  `radio.thelounge.com` → `radio.flowworld.com` and `p.flowlive.com`.
- `conwy.app.elf` — the radio's Lounge application binary from v5.1 firmware.

## Credits
"FW Hacking" — https://fwhacking.blogspot.com/search/label/siesta%20flow
FCC internal photos — https://fccid.io/X280055/Internal-Photos/Internal-photos-1387479
