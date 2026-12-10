# Pure "The Lounge" — local replacement server

A small, dependency-free Python server that stands in for Pure's retired
"The Lounge" portal. It lets a Pure Siesta Flow (and similar Pure Wi-Fi radios
like the Evoke) keep using internet radio and the alarm-clock "Lounge" source
from your own network, without contacting Pure or anyone else.

It builds on the original project by **Jan Fuchs**
([@Oposum01](https://github.com/Oposum01)) —
[github.com/Oposum01/Pure-The-Lounge-Simple-HTTP-Server](https://github.com/Oposum01/Pure-The-Lounge-Simple-HTTP-Server)
— who wrote the first replacement server and did the original reverse
engineering. See [Credits](#credits).

## What it does

When the radio powers on (and every hour after), it performs a two-step login
handshake and then polls a handful of endpoints before fetching a playlist. The
server answers those requests locally and gives the radio a playlist that points
at whatever stream *you* configure. Everything is generated on the fly; the
server never makes outbound connections.

Specifically, it answers:

| Endpoint | Purpose |
|----------|---------|
| `POST /radioportal/content.cds` | the two-phase `X_Login` handshake |
| `GET /radioportal/content.cds?action=…` | the post-login polling API (`X_GetInfo`, `Browse`, `X_GetUserInfo`, …) |
| `GET /radioportal/simple.cds?action=GetTime` | clock sync (plain-text `time=…`) |
| `GET *.m3u` / `*.asx` | the playlist for your stream |

### What it changes about the radio's behaviour

The original portal configured several extra services that the radio then
contacted directly. The replacement server simply doesn't provide them, so the
radio never learns about them:

- **Adverts / editorial / product search / album-art and slideshow servers** —
  these were URLs delivered by the portal (`AdvertURL`, `EditorialAPI`,
  `ProductSearchURL`, image hosts, …). With those entries gone, the radio fetches
  none of them.
- **Music store (paid track purchase and account top-up)** — the relevant digital
  media ("DMD") actions are acknowledged without any transaction, so no shop
  appears and nothing is bought.
- **Account/registration pages, favourites sync** — acknowledged but not stored.
- **Firmware updates** — the server always reports "no update available", so the
  radio never tries to download (and cannot be handed an unsigned image).

This is not primarily about "telemetry": the radio's outbound traffic is login,
account/user info, browsing, and fetching adverts/art. The point is to make the
radio a strictly local device and drop the obsolete to-Pure and third-party
behaviour. See [`FIRMWARE-RE-NOTES.md`](FIRMWARE-RE-NOTES.md) for the full
protocol and what each endpoint does.

### Security posture

- Answers **only** requests whose `Host` header is a known Pure hostname
  (anything else gets `421`); every path maps to a fixed response, never a file.
- Caps POST bodies (64 KiB → `413`), uses socket timeouts, sets
  `Cache-Control: no-store` / `nosniff`, and tolerates the radio dropping
  connections mid-reply without tracebacks.
- Opens no outbound connections.

It listens on all interfaces by default so the radio (a separate device) can
reach it; use `--host` to pin one address.

## Requirements

- **Python 3.14+**, standard library only. Port 80 needs root (or use `--port`).
- Redirect the Pure hostnames on your router to the machine running the server,
  so the radio talks to it instead of the (dead) real portal. Map at least:
  - `radio.thelounge.com`
  - `radio.flowworld.com` (the CNAME target `radio.thelounge.com` resolves to)
  - `p.flowlive.com`
  - optionally `media.thelounge.com`, `i.img.co`, `r.pure.com`,
    `new.thelounge.com`, `connect.pure.com`, `www.thelounge.com`, `www.pure.com`
    (they are answered blank)

  Example (LANCOM), replacing `192.168.1.50` with your server's LAN IP:
  ```
  cd /Setup/DNS/DNS-List
  add radio.thelounge.com 0 192.168.1.50
  add radio.flowworld.com 0 192.168.1.50
  add p.flowlive.com 0 192.168.1.50
  ```
- Optionally block the radio from the internet so nothing beyond this server is
  contacted.

## Usage

```bash
# Serve the radio on the LAN, telling it what to play. --radio-url is optional:
# point it at a direct stream or a Shoutcast/Icecast .m3u/.pls playlist (the
# radio follows playlists itself); omit it to serve an empty playlist.
sudo python3 pure_lounge_server.py \
    --radio-url http://radio.example.org:8000/stream.mp3 --stream-name "My Station"

# Pin a single interface and use a non-privileged port for testing
python3 pure_lounge_server.py --host 127.0.0.1 --port 8080 \
    --radio-url http://radio.example.org:8000/stream.mp3 --debug
```

| Option | Default | Description |
|--------|---------|-------------|
| `--radio-url` / `--stream-url` | *(unset)* | URL the radio plays: a direct audio stream **or** a `.m3u`/`.pls` playlist it will follow. Optional — if omitted the server serves an empty playlist (nothing to play) but still answers every other endpoint |
| `--host` | `0.0.0.0` | Interface to bind (all interfaces by default; pin one address if you prefer) |
| `--port` | `80` | Listen port |
| `--stream-name` | `Local Internet Radio` | Station title |
| `--debug`, `-d` (alias `-v`) | off | Detailed debug output (raw requests, headers, response bodies, decrypted credential) |

### Why a URL, and why a playlist is fine
The real portal's m3u contained a URL that the radio then fetched; in the
capture that was itself another playlist (`…/high.m3u`) which finally listed the
stream (`…/radio.mp3`). So `--radio-url` may point straight at a stream or at a
playlist — either works; the radio follows playlists itself.

### Logging
By default the log shows one readable line per request, so you can follow what
the radio is doing:

```
22:05:45  login phase 2 (140-char credential) -> establishing session
22:05:45  192.168.0.151 POST /radioportal/content.cds -> 200  [X_Login handshake]
22:05:45  192.168.0.151 GET  /radioportal/content.cds -> 200  [GetSystemUpdateID (check whether the portal data changed)]
22:05:45  192.168.0.151 GET  /radioportal/simple.cds  -> 200  [clock sync (GetTime)]
22:05:45  192.168.0.151 GET  /r/27/84/8427.m3u         -> 200  [request playlist (m3u)]
```

Use `--debug` if something isn't working: it adds the full request line,
headers, the response body, and the (decrypted) credential.

## Limitations

- **It is a service replacement, not a firmware image.** The device's own code is
  signed and can only change via Pure's signed upgrade path, so nothing on the
  radio itself is modified. This server controls what the radio *talks to*.
- It does not reproduce the radio's credential cryptography — it simply accepts
  the login by replying as the portal did (see the RE notes for the recovered
  details).
- Album art / slideshow images are not served; cover images may be missing.

## Files

- `pure_lounge_server.py` — the server.
- `lounge_crypto.py` — (Blowfish/XTEA helpers used to decode credentials for
  logging; verified against the firmware).
- `test_pure_lounge_server.py`, `test_lounge_crypto.py` — tests.
- `FIRMWARE-RE-NOTES.md` — reverse-engineering notes: the radio's protocol, the
  login/crypto details, and firmware tooling.
- `AGENTS.md` — notes for contributors/agents.
- `conwy.app.elf`, `Siesta-Flow-after-coldboot-play-lounge.pcap` — the firmware
  binary and portal capture used for the reverse engineering.
- Reverse-engineering tooling: `disas-conwy.sh`, `conwy_scan.py`,
  `lounge_re_funcs.py`, `test_conwy_scan.py`, `emu-harness/`,
  `derive_portal_key.py`, `try_key_derivation.py` (see the RE notes).

## Further reading

- The radio's protocol, the hourly-wakeup/login quirks, what each endpoint does,
  the recovered credential key, and how to disassemble/emulate the firmware are
  all in [`FIRMWARE-RE-NOTES.md`](FIRMWARE-RE-NOTES.md).
- `pure_lounge_server.py --help` lists all options.

## Credits

- **Jan Fuchs ([@Oposum01](https://github.com/Oposum01))** — author of the
  original replacement server and of the original reverse engineering, at
  [github.com/Oposum01/Pure-The-Lounge-Simple-HTTP-Server](https://github.com/Oposum01/Pure-The-Lounge-Simple-HTTP-Server)
  (the pcap capture, the `conwy.app.elf` extraction, and the `X_Login`/playlist
  protocol notes) that this project builds on.
- "FW Hacking" — https://fwhacking.blogspot.com/search/label/siesta%20flow
- FCC internal photos — https://fccid.io/X280055/Internal-Photos/Internal-photos-1387479
