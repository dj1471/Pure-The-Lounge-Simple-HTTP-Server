# AGENTS.md

Guidance for AI coding agents (and humans) working in this repository.

## What this project is

A **local replacement for Pure's retired "The Lounge" portal**. A Pure Siesta
Flow (and similar) Wi-Fi radio still calls `radio.thelounge.com`,
`p.flowlive.com`, etc.; this repo's server answers those HTTP requests locally so
internet radio and the alarm "Lounge" source keep working, without the radio
touching Pure or any third party.

The repo also contains reverse-engineering material for the radio's firmware
application (`conwy.app.elf`) and a loosely-related META emulation harness.

### Hard constraints (do not violate)

- **This is a network service replacement, not a firmware image.** The device's
  binary is a signed META/uClibc executable that can only change via Pure's
  signed upgrade path. Do **not** claim custom firmware is possible; the
  original author's "can't disassemble it" was a mistaken CPU assumption, but
  the *device code* still can't be replaced.
- **Answer only the radio's own endpoints.** Never fetch anything from Pure (or
  anywhere) on the radio's behalf. No outbound network calls from the server.
- **Advertise nothing dangerous.** In particular, never emit a
  `<SoftwareUpgrade>` entry / `Url` in `X_GetSoftwareUpgradeList` or
  `X_GetInfo` (it would make the radio try to download firmware). The update
  check must stay "none available".
- **Don't fabricate protocol details.** The captured portal exchange in
  `Siesta-Flow-after-coldboot-play-lounge.pcap` and the firmware disassembly are
  the source of truth. Match response *element names* exactly — e.g.
  `GetSystemUpdateID`/`Browse`/`Search` responses have **no** `X_` prefix, while
  most others do (`X_GetInfoResponse`, …). Getting this wrong makes the radio
  retry forever.

## Layout

| Path | What it is |
|------|-----------|
| `pure_lounge_server.py` | **The deliverable**: the local portal server. |
| `test_pure_lounge_server.py` | Tests for the server (replay the pcap request shapes). |
| `lounge_crypto.py` | Verified Blowfish + XTEA primitives (tables read from the ELF). `--selftest`. |
| `test_lounge_crypto.py` | Tests for the crypto primitives (incl. a firmware-derived CBC vector). |
| `conwy_scan.py`, `lounge_re_funcs.py` | Helpers to analyse `conwy.dis`. |
| `test_conwy_scan.py` | Tests for the ELF/META facts. |
| `disas-conwy.sh` | Reproduces a correct META disassembly (`conwy.dis`). |
| `emu-harness/` | META user-mode emulator harness that ran the firmware's key routine. |
| `derive_portal_key.py`, `try_key_derivation.py` | Exploratory key-derivation scripts (kept for the record). |
| `README.md` | User-facing docs: setup, DNS/firewall, protocol, limits. |
| `FIRMWARE-RE-NOTES.md` | Firmware identity, tooling, located routines, findings. |
| `conwy.app.elf` | The radio's Lounge application binary (input to the RE tools). |
| `Siesta-Flow-after-coldboot-play-lounge.pcap` | Ground-truth capture of the portal. |
| `2023-05-03-pure-server.py` | Original upstream script, **kept verbatim for history — do not lint, format, or "fix" it.** |

Generated artifacts (git-ignored): `conwy.dis`, `.conwy_metag.elf`,
`emu-harness/harness`, `emu-harness/enc2`, `emu-harness/seg*.bin`, caches.

## Environment & tooling

- **Python 3.14+**, standard library only at runtime.
- Lint/format/type-check: **ruff**, **black**, **mypy**, configured in
  `pyproject.toml` (`target-version = py314`, line length 88).
- Containers: **podman** is used for tools not on the host (Fedora image for
  `binutils-metag-linux-gnu`; `python:3.14-slim` for black/ruff/mypy). If a tool
  is missing, prefer a podman container over installing on the host.
- **Run black under Python 3.14** — its AST-equivalence safety check refuses to
  run on older interpreters when targeting 3.14.

## Commands

```bash
# Tests (all of them; run from the repo root)
python3 -m unittest -v test_pure_lounge_server.py test_lounge_crypto.py test_conwy_scan.py

# Crypto self-check (verifies the Blowfish tables/vectors and XTEA round-trip)
python3 lounge_crypto.py --selftest

# Lint / format / types
ruff check .            # or: ruff check *.py emu-harness/*.py
black --check .         # run under Python 3.14
mypy *.py

# Try the server locally without root
python3 pure_lounge_server.py --host 127.0.0.1 --port 8080 \
    --radio-url http://radio.example.org:8000/stream.m3u --debug
```

`--radio-url` is **required** and may be a direct audio stream **or** a
Shoutcast/Icecast `.m3u`/`.pls` playlist (the radio follows playlists).

Firmware RE (optional; needs podman):
```bash
./disas-conwy.sh        # writes conwy.dis
python3 lounge_re_funcs.py
```

## Conventions

- Public entry points and non-trivial functions get docstrings; explain *why*
  when the behaviour encodes a protocol quirk (e.g. why phase-2 login must carry
  `Set-Cookie`, why `GetTime` is plain text not XML). Keep over-explaining and
  security-theatre comments out of the code — put rationale in `README.md`.
- Keep the server dependency-free (stdlib + `lounge_crypto`). Bind to `0.0.0.0`
  by default (the radio is another device); `--host` pins an interface.
- Logging: one human-readable INFO line per request; detailed request/response
  and decrypted-credential output only under `--debug`.
- Never log the radio's MAC or store its identity.

## Change checklist

1. Run the tests, `ruff check`, `black --check`, `mypy`.
2. If you touch an endpoint's response, cross-check the element name against
   the pcap (and `lounge_re_funcs.py`/`conwy.dis` when needed).
3. Update `README.md` (user-facing) and/or `FIRMWARE-RE-NOTES.md` (RE) rather
   than leaving knowledge only in code comments.
4. Don't reformat or edit `2023-05-03-pure-server.py`.
