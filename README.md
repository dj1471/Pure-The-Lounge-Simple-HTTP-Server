# Pure "The Lounge" — local replacement service (and firmware notes)

## Introduction
This project replaces Pure's "The Lounge" portal for Pure Siesta Flow (and
other Pure Wi-Fi radios like Evoke) with a self-hosted local service, after
Pure shut the portal down on 9 May 2023.

It builds on the original project by **Jan Fuchs**
([@Oposum01](https://github.com/Oposum01)) —
[github.com/Oposum01/Pure-The-Lounge-Simple-HTTP-Server](https://github.com/Oposum01/Pure-The-Lounge-Simple-HTTP-Server)
— who wrote the first replacement server and did the original reverse
engineering. See [Credits](#credits).

Two things live here:

1. **`pure_lounge_server.py`** — a self-contained replacement for Pure's retired
   Lounge portal. It answers only what the radio asks *it* to answer, keeps
   internet radio + the alarm-clock "Lounge" source working, and switches off the
   obsolete adverts / shop / track-purchase / telemetry behaviour locally.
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
- Redirect, on your router, the Pure hostnames to the machine running this
  server (its LAN IP — e.g. `192.168.1.50`; use whatever your box actually has).
  Map at least:
  - `radio.thelounge.com`
  - `radio.flowworld.com` (also listed so the CNAME target is covered)
  - `p.flowlive.com`
  - `media.thelounge.com`, `i.img.co`, `r.pure.com`, `new.thelounge.com`,
    `connect.pure.com`, `www.thelounge.com`, `www.pure.com` (answered blank)
- Block the radio from reaching the internet directly (firewall/DNS pin-hole)
  so nothing beyond this server is contacted. Example LANCOM (replace
  `192.168.1.50` with your server's IP):
  ```
  cd /Setup/DNS/DNS-List
  add radio.thelounge.com 0 192.168.1.50
  add radio.flowworld.com 0 192.168.1.50
  add p.flowlive.com 0 192.168.1.50
  ```
- Python 3.14+ (standard library only). Port 80 needs root.

## Usage

```bash
# Serve the radio on the LAN. --radio-url is required: point it at whatever
# the radio should play (a direct stream, or a Shoutcast/Icecast .m3u/.pls
# playlist which the radio will fetch and follow).
sudo python3 pure_lounge_server.py \
    --radio-url http://radio.example.org:8000/stream.mp3 --stream-name "My Station"

# Pin a single interface and use a non-privileged port for testing
python3 pure_lounge_server.py --host 127.0.0.1 --port 8080 \
    --radio-url http://radio.example.org:8000/stream.mp3 --debug
```

| Option | Default | Description |
|--------|---------|-------------|
| `--radio-url` / `--stream-url` | *(required)* | URL the radio plays: a direct audio stream **or** a `.m3u`/`.pls` playlist it will follow. Placed in the m3u we serve and the Browse result |
| `--host` | `0.0.0.0` | Interface to bind. All interfaces by default (the radio is another device); pin a single address if you prefer |
| `--port` | `80` | Listen port |
| `--stream-name` | `Local Internet Radio` | Station title |
| `--debug`, `-d` (alias `-v`) | off | Detailed debug output: raw requests, headers, response bodies, credential plaintext |

### Addressing and access
The server must be reachable from the radio, so it listens on `0.0.0.0` (all
interfaces) by default; restrict it with `--host` if you want. It still only
answers requests whose `Host` header is one of the Pure hostnames (anything else
gets `421`), caps POST bodies at 64 KiB, uses socket timeouts, and never opens
outbound connections — but those are defence in depth, not a reason to bind to
loopback (which would make it unusable from the radio).

### Why a URL, and why a playlist is fine
The real portal's m3u contained a URL that the radio then fetched; in the
capture that was itself another playlist (`…/high.m3u`) which finally listed the
stream (`…/radio.mp3`). So `--radio-url` may point straight at a stream or at a
playlist — either works; the radio follows playlists itself.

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
  removed from `X_GetInfo` or answered blank, so the radio never reaches them.
- **No account/shop data:** `X_DMDUserInfo` returns no account data and
  purchase/top-up actions are acknowledged without any transaction. The radio's
  MAC is not logged (the old script logged the whole credential, MAC included).
- **HTTP hardening:** `Host` allow-list, request-body cap, socket timeouts,
  `Cache-Control: no-store`, `nosniff`, `HttpOnly` session cookie, and no path is
  ever mapped to a file on disk (every route returns a fixed response).
- **Tests:** `python3 -m unittest -v test_pure_lounge_server.py test_lounge_crypto.py test_conwy_scan.py`.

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
- `pure_lounge_server.py` — local replacement service.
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
- `Siesta-Flow-after-coldboot-play-lounge.pcap` — capture of the radio talking to
  `radio.thelounge.com` → `radio.flowworld.com` and `p.flowlive.com`.
- `conwy.app.elf` — the radio's Lounge application binary from v5.1 firmware.

## Credits
- **Jan Fuchs ([@Oposum01](https://github.com/Oposum01))** — author of the
  original replacement server and of the original reverse engineering, at
  [github.com/Oposum01/Pure-The-Lounge-Simple-HTTP-Server](https://github.com/Oposum01/Pure-The-Lounge-Simple-HTTP-Server)
  (the pcap capture, the `conwy.app.elf` extraction, and the `X_Login`/playlist
  protocol notes) that this project builds on.
- "FW Hacking" — https://fwhacking.blogspot.com/search/label/siesta%20flow
- FCC internal photos — https://fccid.io/X280055/Internal-Photos/Internal-photos-1387479
