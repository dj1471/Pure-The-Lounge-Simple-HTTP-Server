#!/usr/bin/env python3
"""
Pure "The Lounge" local replacement service (hardened successor to
2023-05-03-pure-server.py).

What this does
--------------
Pure's Lounge portal (radio.thelounge.com, p.flowlive.com, media.thelounge.com,
www.thelounge.com/...) was shut down in May 2023. This server answers the
requests a Pure Siesta Flow / Evoke Wi-Fi radio still makes so that:

  * Internet radio + alarm-clock "Lounge" source keep working (self-hosted),
  * every advertisement / shop / track-purchase / remote-telemetry feature of
    the obsolete portal is switched off locally,
  * the radio is never redirected to a third party (privacy / security).

Everything the radio used to fetch from Pure's network is answered locally: no
XML/HTML or media from Pure is fetched on the radio's behalf, and by default no
data about the radio is read from or written to any external host.

Scope
-----
This is a network service replacement, NOT a firmware image. The radio's own
binary (conwy.app.elf) is a signed AlphaMosaic VideoCore/uClibc executable that
can only be changed through Pure's signed upgrade path, so code on the device
cannot be replaced. See README.md ("Replacing the firmware") for why that is,
and for how to keep the radio off the public internet entirely.

Run it
------
    sudo python3 pure_lounge_server.py --radio-url http://192.168.0.10:8000/live.mp3

Security defaults:
    * binds to 127.0.0.1 unless --host is given explicitly,
    * refuses requests/filenames for anything not on an explicit allow-list,
    * caps request bodies, rejects oversized headers, no directory listing,
    * never forwards the radio's identity (MAC) to anyone.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import logging
import os
import signal
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from typing import ClassVar
from urllib.parse import parse_qs, unquote, urlparse
from xml.sax.saxutils import escape as xml_escape
from zoneinfo import ZoneInfo

import lounge_crypto as lc

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Hostnames the radio asks our DNS (router) to resolve. Each one is answered
# only by this service; nothing is ever forwarded upstream from here.
SERVICE_HOSTS = frozenset(
    {
        "radio.thelounge.com",
        "radio.flowworld.com",
        "p.flowlive.com",
        "media.thelounge.com",
        "i.img.co",
        "r.pure.com",
        "new.thelounge.com",
        "connect.pure.com",
        "www.thelounge.com",
        "www.pure.com",
    }
)

MAX_CONTENT_LENGTH = 64 * 1024  # POST bodies are tiny form posts
DEFAULT_RADIO_URL = "http://127.0.0.1:8000/live.mp3"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 80

# Credential lengths observed in the pcap:
#   phase 1 -> 128 chars  -> server replies with the 64-char session key
#   phase 2 -> 140 chars  -> server replies with an empty X_LoginResponse OK
CRED_LEN_PHASE_1 = 128
CRED_LEN_PHASE_2 = 140

# Recovered by emulating conwy.app.elf 0x100a8f00 (see emu-harness/ and
# FIRMWARE-RE-NOTES.md): the radio encrypts the CredentialObject with
# Blowfish-CBC under this constant key (device-independent).
LOUNGE_KEY = b"super secret key 54321 pure 2007"


def decode_credential(credential: str) -> bytes | None:
    """base64-decode and Blowfish-CBC-decrypt a CredentialObject.

    Returns the raw plaintext, or None if it is not valid base64/block-sized.
    The plaintext is device/session data (nonce + token), so it is usually
    binary; this is for diagnostics/validation, not text parsing.
    """
    if not credential:
        return None
    try:
        raw = base64.b64decode(credential + "=" * (-len(credential) % 4), validate=True)
    except binascii.Error:
        return None
    if not raw or len(raw) % 8:
        return None
    return lc.Blowfish(LOUNGE_KEY).decrypt_cbc(raw)


# Static key returned by the original portal (see pcap). The client's derived
# proof is not yet modelled; every login is nevertheless accepted locally.
SESSION_KEY = "k+suO3y/h9YhWx9rYsfCNDKh3KXFceUkiSsuGzcf6nW9cfqWVCpPioqGqDOmntTS"

log = logging.getLogger("pure-lounge")

# ---------------------------------------------------------------------------
# SOAP / XML templates
# ---------------------------------------------------------------------------

SOAP_ENV = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
    's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" '
    'xmlns:pure="http://pure.com/portal/soap"><s:Body>'
    "{body}"
    "</s:Body></s:Envelope>"
)

# Most actions reply with <u:X_<action>Response>, but a few are named without
# the X_ prefix in the firmware's own response tables and in the captured
# portal replies (pcap): GetSystemUpdateID/Browse/Search/GetSearchCapabilities/
# GetSortCapabilities. Sending the wrong root name makes the radio treat the
# reply as invalid and retry.
_NO_X_PREFIX = frozenset(
    {
        "GetSystemUpdateID",
        "Browse",
        "Search",
        "GetSearchCapabilities",
        "GetSortCapabilities",
    }
)


def _response_element(action: str) -> str:
    # Actions arrive either as "X_GetInfo" (already prefixed) or "Login"; the
    # correct response root is action-name + "Response", with an "X_" prefix
    # except for the handful of unprefixed UPnP-style ones.
    base = action.removeprefix("X_")
    if base in _NO_X_PREFIX:
        return f"{base}Response"
    return f"X_{base}Response"


def soap(action: str, inner: str = "") -> bytes:
    """Wrap `inner` in the radio's expected <u:...Response> envelope."""
    tag = _response_element(action)
    resp = (
        f"<u:{tag} "
        'xmlns:u="urn:schemas-upnp-org:service:ContentDirectory:1">'
        f"{inner}"
        f"</u:{tag}>"
    )
    return SOAP_ENV.format(body=resp).encode("utf-8")


def _esc(text: str) -> str:
    """XML-escape a value (stdlib; escapes &, <, >)."""
    return xml_escape(text)


def _lounge_time(tz_name: str | None = None) -> str:
    """Timestamp in the portal's format 'DD/MM/YYYY HH:MM:SS+HH:MM'.

    The radio's GetTime parser uses strptime("%d/%m/%Y%n%H:%M:%S") — it does
    not read the offset — and applies its own TZ separately, so what matters is
    the *local* wall-clock in the requested zone. If the radio supplied a
    Timezone=... query parameter, honour it via zoneinfo; else use server-local.
    """
    tz = None
    if tz_name:
        try:
            tz = ZoneInfo(tz_name)
        except (KeyError, ValueError):  # unknown/invalid zone -> server-local
            tz = None
    now = datetime.now(tz) if tz else datetime.now().astimezone()
    off = now.strftime("%z") or "+0000"
    colon = f"{off[:3]}:{off[3:]}" if len(off) >= 5 else off
    return now.strftime("%d/%m/%Y %H:%M:%S") + colon


# Plain-language description of an action/path, so a non-expert reading the
# log understands what the radio is doing.
_ACTION_HELP = {
    "GetSystemUpdateID": "check whether the portal data changed",
    "X_GetNameList": "fetch region/language lists",
    "X_GetInfo": "get server time + configuration",
    "GetTime": "sync its clock",
    "X_DMDUserInfo": "fetch account/music-store info",
    "X_GetUserInfo": "fetch account info",
    "Browse": "browse stations/menus",
    "Search": "search the portal",
    "X_BrowseByLetter": "browse stations by letter",
    "X_GetFilterList": "fetch browse filters",
    "X_GetSoftwareUpgradeList": "check for firmware updates",
    "X_Status": "report its status",
    "X_RegisterDevice": "register the device",
    "X_RegisterUser": "register the user",
    "X_UnregisterDevice": "unregister the device",
    "X_AddFav": "add a favourite",
    "X_RemoveFav": "remove a favourite",
    "X_ClearFav": "clear favourites",
}


def _first(qs: dict[str, list[str]], key: str, default: str = "") -> str:
    """First value for a query parameter, or `default` when absent/empty."""
    vals = qs.get(key)
    return vals[0] if vals else default


def describe_request(method: str, path: str, qs: dict[str, list[str]]) -> str:
    """Human-readable summary of what the radio asked for."""
    action = _first(qs, "action")
    if path == "/radioportal/simple.cds" and action == "GetTime":
        return "clock sync (GetTime)"
    if action:
        help_txt = _ACTION_HELP.get(action, "portal request")
        return f"{action} ({help_txt})"
    if path == "/radioportal/content.cds" and method == "POST":
        return "X_Login handshake"
    if path.endswith(".m3u"):
        return "request playlist (m3u)"
    if path.endswith(".asx"):
        return "request playlist (asx)"
    return path


# ---------------------------------------------------------------------------
# Service state (created once per process)
# ---------------------------------------------------------------------------


@dataclass
class Lounge:
    radio_url: str = DEFAULT_RADIO_URL
    stream_name: str = "Local Internet Radio"
    station_id: str = "local-1"
    # Some menus are addressed as ObjectID=<container>|<station>; keep a couple
    # of stable ids so the radio's Browse calls resolve to the local stream.
    object_id: str = "F388286"
    prefer_local_only: bool = True
    _sessions: dict[str, float] = field(default_factory=dict)  # token -> created
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def playlist(self) -> bytes:
        body = (
            "#EXTM3U\n"
            "#EXT-IMG-INF:IS-PLAYLIST=TRUE,StreamFormat=SHOUTCAST/SHOUTCAST,"
            "AudioFormat=MP3,Bitrate=128\n"
            f"{self.radio_url}\n"
        )
        return body.encode("utf-8")

    def asx(self) -> bytes:
        body = (
            '<ASX version="3.0">\n'
            "<ENTRY>\n"
            f"<TITLE>{_esc(self.stream_name)}</TITLE>\n"
            f'<REF HREF="{_esc(self.radio_url)}" />\n'
            "</ENTRY>\n"
            "</ASX>\n"
        )
        return body.encode("utf-8")


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------


class PureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "pure-lounge-local/1"
    sys_version = ""
    # Injected as a subclass attribute by build_server() before use.
    lounge: ClassVar[Lounge]

    # -- safety limits -----------------------------------------------------

    def setup(self) -> None:
        super().setup()
        # Bound the time a slow/stuck client can hold a thread.
        self.connection.settimeout(30)
        self._status_code = 0

    def handle_one_request(self) -> None:
        """Tolerate the radio resetting the connection mid-exchange.

        The Siesta Flow closes sockets abruptly (e.g. when it abandons a
        retried login); those must not raise tracebacks in our logs.
        """
        try:
            super().handle_one_request()
        except (ConnectionResetError, BrokenPipeError, TimeoutError):
            self.close_connection = True

    def _read_body(self) -> bytes | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._status(400)
            return None
        if length < 0 or length > MAX_CONTENT_LENGTH:
            self._status(413)
            return None
        return self.rfile.read(length) if length else b""

    # -- response helpers --------------------------------------------------

    def _send(
        self,
        status: int,
        body: bytes,
        ctype: str = "text/plain; charset=utf-8",
        extra: dict[str, str] | None = None,
    ) -> None:
        try:
            self.send_response(status)
            self._status_code = status
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            # The radio is the only allowed consumer; keep caching minimal/private.
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD" and body:
                self.wfile.write(body)
            if body:
                log.debug(
                    "response %d (%d bytes): %s",
                    status,
                    len(body),
                    body[:400].decode("utf-8", "replace"),
                )
        except (ConnectionResetError, BrokenPipeError):
            # The radio hung up before we finished replying; nothing to do.
            self.close_connection = True

    def _status(self, status: int) -> None:
        self._send(status, b"")

    def _xml(self, body: bytes, extra: dict[str, str] | None = None) -> None:
        self._send(200, body, "text/xml; charset=UTF-8", extra)

    # -- routing -----------------------------------------------------------

    def _host(self) -> str:
        host = (self.headers.get("Host") or "").strip().lower()
        return host.split(":", 1)[0]

    # http.server dispatch methods (names fixed by the framework).
    def do_GET(self) -> None:
        self._serve("GET")

    def do_HEAD(self) -> None:
        self._serve("HEAD")

    def do_POST(self) -> None:
        self._serve("POST")

    def _serve(self, method: str) -> None:
        """Dispatch and emit one human-readable log line for the request."""
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        what = describe_request(method, parsed.path, qs)
        log.debug("request from %s: %s %s", self.client_address[0], method, self.path)
        for key in ("Host", "Content-Type", "Content-Length", "Cookie", "Pure-Config"):
            v = self.headers.get(key)
            if v is not None:
                log.debug("  %s: %s", key, v)
        try:
            self._dispatch(method)
        finally:
            status = self._status_code or 0
            log.info(
                "%s %-4s %s -> %d  [%s]",
                self.client_address[0],
                method,
                parsed.path,
                status,
                what,
            )

    def _dispatch(self, method: str) -> None:
        host = self._host()
        if host not in SERVICE_HOSTS:
            # Unknown Host: don't serve anything, don't leak who we are.
            log.warning(
                "ignored request for unrecognised Host %r " "(not a Pure hostname)",
                host,
            )
            self._status(421)  # Misdirected Request
            return

        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=True)

        if method == "POST" and path == "/radioportal/content.cds":
            self._handle_login()
            return

        if method in ("GET", "HEAD") and path == "/radioportal/content.cds":
            self._handle_content(qs)
            return

        if method in ("GET", "HEAD") and path == "/radioportal/simple.cds":
            self._handle_simple(qs)
            return

        # Pure playlist/media endpoints: local stream only.
        if method in ("GET", "HEAD") and path.endswith(".m3u"):
            self._send(200, self.lounge.playlist(), "audio/x-mpegurl")
            return
        if method in ("GET", "HEAD") and path.endswith(".asx"):
            self._send(200, self.lounge.asx(), "video/x-ms-asf")
            return

        # Media / advert / editorial HTML never fetched from Pure again.
        if method in ("GET", "HEAD") and _is_retired(path, host):
            self._send(200, b"", "text/plain; charset=utf-8")
            return

        log.warning("unexpected request %s %s (host=%s) -> 404", method, path, host)
        self._status(404)

    # -- X_Login handshake -------------------------------------------------

    def _handle_login(self) -> None:
        body = self._read_body()
        if body is None:
            return
        try:
            form = parse_qs(
                unquote(body.decode("utf-8", "replace")), keep_blank_values=True
            )
        except Exception:
            self._status(400)
            return

        action = _first(form, "action")
        if action != "X_Login":
            # Any other POSTed action (e.g. X_RegisterDevice/X_RegisterUser on
            # first boot, favourites): acknowledge with a valid SOAP envelope so
            # the radio never falls into an error/retry loop. The firmware sends
            # everything except login as GET in practice, but be lenient.
            log.info("radio posted %s (acknowledged)", action or "unknown action")
            self._xml(soap(action.removeprefix("X_")))
            return

        credential = _first(form, "pure:CredentialObject")
        # MAC is deliberately not logged (privacy). Length identifies the phase.
        if len(credential) == CRED_LEN_PHASE_1:
            log.info("login phase 1 (128-char credential) -> sending session key")
        elif len(credential) == CRED_LEN_PHASE_2:
            log.info("login phase 2 (140-char credential) -> establishing session")
        else:
            log.info("login with unexpected credential length %d", len(credential))
        # With the recovered key we can also show the (binary) plaintext.
        plain = decode_credential(credential)
        if plain is not None:
            log.debug("credential plaintext (%d bytes): %s", len(plain), plain.hex())
        else:
            log.debug("credential could not be decoded (len=%d)", len(credential))

        if len(credential) == CRED_LEN_PHASE_1:
            self._xml(soap("Login", f"<pure:Response>{SESSION_KEY}</pure:Response>"))
        elif len(credential) == CRED_LEN_PHASE_2:
            # Session established: hand out a local, server-side session token.
            token = os.urandom(48).hex()
            with self.lounge._lock:
                self.lounge._sessions[token] = time.time()
            self._xml(
                soap("Login"),
                {"Set-Cookie": f"sdata={token}; Path=/; HttpOnly"},
            )
        else:
            # Unknown/empty credential: still answer so the radio proceeds, but
            # don't hand out a session.
            self._xml(soap("Login"))

    # -- content.cds -------------------------------------------------------

    def _handle_content(self, qs: dict[str, list[str]]) -> None:
        action = _first(qs, "action")

        if action == "GetSystemUpdateID":
            self._xml(soap(action, "<Id>1</Id>"))
            return

        if action == "X_GetNameList":
            # Region/language lists the radio used for its menus.
            self._xml(
                soap(
                    action,
                    "<pure:NameList>&lt;upnp:region&gt;GB{United Kingdom}"
                    "&lt;/upnp:region&gt;</pure:NameList>",
                )
            )
            return

        if action == "X_GetInfo":
            # Time plus a ConfigData block with every obsolete endpoint removed.
            tz = _first(qs, "pure:Timezone") or _first(qs, "Timezone") or None
            now = _lounge_time(tz)
            config = (
                '&lt;Entry Key="StatusUpdateInterval" Value="10" UpdateID="1" /&gt;'
            )
            self._xml(
                soap(
                    action,
                    (
                        f"<pure:CurrentTime>{_esc(now)}</pure:CurrentTime>"
                        "<pure:UserInfo>&lt;RegRadioCount&gt;1&lt;/RegRadioCount&gt;"
                        "</pure:UserInfo><pure:SoftwareUpgrades />"
                        f"<pure:ConfigData>{config}</pure:ConfigData>"
                    ),
                )
            )
            return

        if action == "X_DMDUserInfo":
            # Don't decrypt the radio's request; answer "no purchases/credit".
            self._xml(soap(action, "<pure:Response></pure:Response>"))
            return

        if action == "X_GetUserInfo":
            self._xml(
                soap(
                    action,
                    "<pure:UserInfo>&lt;RegRadioCount&gt;1&lt;/RegRadioCount&gt;"
                    "</pure:UserInfo>",
                )
            )
            return

        if action in ("Browse", "X_BrowseByLetter", "Search"):
            self._xml(soap(action, self._browse_results(action)))
            return

        if action == "X_GetFilterList":
            self._xml(
                soap(
                    action,
                    "<pure:FilterList>dc:title,upnp:class,desc" "</pure:FilterList>",
                )
            )
            return

        if action == "X_GetSoftwareUpgradeList":
            # Firmware update check (xsoftwareupgrade.c). An empty upgrade list
            # is the correct "no upgrade available" answer: the radio only
            # downloads when a <SoftwareUpgrade> entry (InternalBuild /
            # BuildNumber / Version / Url) is present, so we advertise none.
            # There is no separate update host in the firmware — it all goes
            # through this portal call and X_GetInfo's <SoftwareUpgrades/>.
            self._xml(soap(action))
            return

        if action in ("X_Status", "X_GetAppletPrefs"):
            self._xml(soap(action))
            return

        if action in (
            "X_AddFav",
            "X_RemoveFav",
            "X_ClearFav",
            "X_DeviceAttributeChanged",
            "X_SetAppletPrefs",
            "X_InstallApplet",
            "X_UninstallApplet",
            "X_RegisterUser",
            "X_RegisterDevice",
            "X_UnregisterDevice",
            "X_DMDGetTrackPrice",
            "X_DMDGetTopupAmounts",
            "X_DMDTopup",
            "X_DMDPurchaseTrack",
            "X_DMDGetSecurityNonce",
        ):
            # Features we intentionally ignore locally: acknowledgements only.
            log.debug("ignoring retired action %s (acknowledged)", action)
            self._xml(soap(action))
            return

        log.debug("unknown content action %r -> empty response", action)
        self._xml(soap(action or "Unknown"))

    def _browse_results(self, action: str) -> str:
        lounge = self.lounge
        # A single local station object, matching the radio's Browse response.
        didl = (
            "<DIDL-Lite>"
            '<item id="local-1" parentID="0" restricted="1">'
            f"<dc:title>{_esc(lounge.stream_name)}</dc:title>"
            "<upnp:class>object.item.audioItem.audioBroadcast</upnp:class>"
            '<res protocolInfo="http-get:*:audio/mpeg:*">'
            f"{_esc(lounge.radio_url)}"
            "</res></item></DIDL-Lite>"
        )
        return (
            f"<Result>{didl}</Result>"
            "<NumberReturned>1</NumberReturned><TotalMatches>1</TotalMatches>"
            "<UpdateID>0</UpdateID>"
        )

    # -- simple.cds --------------------------------------------------------

    def _handle_simple(self, qs: dict[str, list[str]]) -> None:
        action = _first(qs, "action")
        if action == "GetTime":
            # Real portal returns plain text `time=DD/MM/YYYY HH:MM:SS±HH:MM`
            # as text/html (not XML) — the radio parses this for clock sync.
            tz = _first(qs, "Timezone") or None
            body = f"time={_lounge_time(tz)}".encode()
            self._send(200, body, "text/html; charset=utf-8")
            return
        self._xml(soap(action or "Unknown"))

    # -- logging -----------------------------------------------------------

    def log_message(self, fmt: str, *args) -> None:
        log.debug("%s - %s", self.address_string(), fmt % args)


def _is_retired(path: str, host: str) -> bool:
    """Endpoints that only existed to advertise, shop, or phone home."""
    retired_prefixes = (
        "/adverts/",
        "/defaultobject/",
        "/contentsearch/",
        "/editorial",
        "/l/api/",
        "/uk/api/",
        "/mobile/help",
        "/me",
    )
    retired_hosts = {
        "media.thelounge.com",
        "i.img.co",
        "r.pure.com",
        "new.thelounge.com",
        "connect.pure.com",
        "www.thelounge.com",
        "www.pure.com",
    }
    return host in retired_hosts or path.startswith(retired_prefixes)


# ---------------------------------------------------------------------------
# Throttled, thread-per-connection server
# ---------------------------------------------------------------------------


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 16

    def __init__(
        self,
        addr: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
    ) -> None:
        if ":" in addr[0]:
            self.address_family = socket.AF_INET6
        super().__init__(addr, handler)

    def handle_error(
        self,
        request: socket.socket | tuple[bytes, socket.socket],
        client_address: tuple[str, int],
    ) -> None:
        """Don't spray tracebacks for ordinary client disconnects."""
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, TimeoutError)):
            log.debug("client %s disconnected", client_address)
            return
        super().handle_error(request, client_address)


def build_server(lounge: Lounge, host: str, port: int) -> Server:
    handler = type("BoundPureHandler", (PureHandler,), {"lounge": lounge})
    return Server((host, port), handler)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Local replacement for Pure's retired 'The Lounge' portal. "
        "Answers only the radio's own service requests and disables "
        "all obsolete third-party (ads/shop/telemetry) behaviour."
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=f"Address to bind (default: {DEFAULT_HOST}; "
        "use 0.0.0.0 or the LAN IP to serve the radio)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Port to listen on (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--radio-url",
        default=DEFAULT_RADIO_URL,
        help=f"Audio stream the radio should play " f"(default: {DEFAULT_RADIO_URL})",
    )
    parser.add_argument(
        "--stream-name",
        default="Local Internet Radio",
        help="Display name of the station",
    )
    parser.add_argument(
        "--debug",
        "-d",
        "--verbose",
        "-v",
        dest="debug",
        action="store_true",
        help="Enable detailed debugging output (raw requests, "
        "headers, bodies, credential plaintext)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format=(
            "%(asctime)s  %(message)s"
            if not args.debug
            else "%(asctime)s [%(levelname)s] %(message)s"
        ),
        datefmt="%H:%M:%S" if not args.debug else "%Y-%m-%d %H:%M:%S",
    )

    lounge = Lounge(radio_url=args.radio_url, stream_name=args.stream_name)
    try:
        httpd = build_server(lounge, args.host, args.port)
    except PermissionError:
        log.error(
            "permission denied binding %s:%d (port <1024 needs root)",
            args.host,
            args.port,
        )
        return 1
    except OSError as exc:
        log.error("cannot start server: %s", exc)
        return 1

    def _stop(_signum, _frame):
        log.info("shutting down")
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    log.info(
        "serving on http://%s:%d (stream: %s)", args.host, args.port, args.radio_url
    )
    log.info(
        "waiting for the radio; each request will be logged below "
        "(use --debug for detail)"
    )
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
