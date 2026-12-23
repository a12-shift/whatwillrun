"""Download pages and files to look at them. Nothing is written to the disk, nothing is run."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urlencode, urljoin, urlsplit

MAX_HOPS = 5
KEPT = 80_000_000  # the end of a bigger file is only used for its fingerprint
AGENTS = {
    "browser": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/143.0.0.0 Safari/537.36",
    "powershell": "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.5486",
    "curl": "curl/8.11.1",
    "": "whatwillrun",
}
_PRIVATE_HEADERS = {"authorization", "x-apikey", "auth-key", "cookie"}


@dataclass
class Fetched:
    url: str
    final_url: str = ""
    status: int = 0
    data: bytes = b""
    sha256: str = ""
    size: int = 0
    complete: bool = False
    error: str = ""
    content_type: str = ""
    hops: list[str] = field(default_factory=list)

    @property
    def text(self) -> str | None:
        return decode(self.data) if self.complete and not self.error else None


def decode(data: bytes) -> str | None:
    """The text of a file, or None when it is not a text."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    sample = data[:4096]
    if b"\0" in sample or data[:2] == b"MZ":
        return None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        odd = sum(byte < 9 or 13 < byte < 32 for byte in sample)
        return None if odd > len(sample) / 50 else data.decode("cp1252", "replace")


def allowed_address(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    mapped = getattr(ip, "ipv4_mapped", None)
    return (mapped or ip).is_global and not ip.is_multicast


class _Connection(http.client.HTTPConnection):
    """Connects to the address that was checked, so that a second DNS answer changes nothing."""

    def __init__(self, host: str, port: int, address: str, timeout: float, secure: bool):
        super().__init__(host, port, timeout=timeout)
        self.address, self.secure = address, secure

    def connect(self) -> None:
        self.sock = socket.create_connection((self.address, self.port), self.timeout)
        if self.secure:
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            self.sock = context.wrap_socket(self.sock, server_hostname=self.host)


class Fetcher:
    def __init__(
        self,
        offline: bool = False,
        allow_private: bool = False,
        allowed_hosts: set[str] | None = None,
        max_bytes: int = 600_000_000,
        timeout: float = 15,
        max_seconds: float = 45,
    ):
        self.offline = offline
        self.allow_private = allow_private
        self.allowed_hosts = allowed_hosts or set()
        self.max_bytes = max_bytes
        self.timeout = timeout
        self.max_seconds = max_seconds
        self.seen: dict[tuple[str, str, str, str], Fetched] = {}

    def get(self, url: str, agent: str = "", headers: dict[str, str] | None = None,
            form: dict[str, str] | None = None) -> Fetched:  # fmt: skip
        """Ask for an address, or send it a form."""
        sent = urlencode(form or {})
        key = (url, agent, (headers or {}).get("Accept", ""), sent)
        if key not in self.seen:
            self.seen[key] = self._get(url, agent, headers or {}, sent)
        return self.seen[key]

    def _get(self, url: str, agent: str, headers: dict[str, str], form: str) -> Fetched:
        page = Fetched(url)
        deadline = time.monotonic() + self.max_seconds
        first_host = urlsplit(url).netloc if "://" in url else ""
        here = url
        while True:
            page.hops.append(here)
            page.final_url = here
            try:
                following = self._one(here, agent, headers, page, deadline, first_host, form)
                form = ""  # a redirection never receives it
            except _Refused as refusal:
                page.error = str(refusal)
                return page
            except (OSError, http.client.HTTPException, ValueError) as error:
                page.error = "bad_certificate" if isinstance(error, ssl.SSLCertVerificationError) else (
                    "no_answer")  # fmt: skip
                return page
            if following is None:
                return page
            if len(page.hops) > MAX_HOPS:
                page.error = "too_many_redirections"
                return page
            here = following

    def _address(self, host: str, port: int) -> str:
        try:
            found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            raise _Refused("no_such_site") from None
        addresses = [str(entry[4][0]) for entry in found]
        anywhere = self.allow_private or host in self.allowed_hosts
        if not anywhere and not (addresses and all(map(allowed_address, addresses))):
            raise _Refused("private_address")
        return addresses[0]

    def _one(self, url: str, agent: str, headers: dict[str, str], page: Fetched, deadline: float,
             first_host: str, form: str = "") -> str | None:  # fmt: skip
        """Ask for one address. Returns the next one when there is a redirection."""
        try:
            parts = urlsplit(url)
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            raise _Refused("not_a_web_address") from None
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise _Refused("not_a_web_address")
        if self.offline:
            raise _Refused("offline")
        host = parts.hostname.encode("idna").decode() if not parts.hostname.isascii() else parts.hostname
        connection = _Connection(host, port, self._address(host, port), self.timeout, parts.scheme == "https")
        # A browser does not write the usual port in Host, and some sites answer with another page when they see it.
        usual = port == (443 if parts.scheme == "https" else 80)
        named = f"[{host}]" if ":" in host else host
        sent = {"Host": named if usual else f"{named}:{port}", "User-Agent": AGENTS.get(agent, agent), "Accept": "*/*",
                "Accept-Encoding": "identity"}  # fmt: skip
        same_site = parts.netloc == first_host
        sent |= {k: v for k, v in headers.items() if same_site or k.lower() not in _PRIVATE_HEADERS}
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        try:
            if form:
                sent["Content-Type"] = "application/x-www-form-urlencoded"
                connection.request("POST", _quoted(path), body=form, headers=sent)
            else:
                connection.request("GET", _quoted(path), headers=sent)
            answer = connection.getresponse()
            page.status = answer.status
            page.content_type = answer.headers.get("Content-Type", "")
            target = answer.headers.get("Location")
            if answer.status in (301, 302, 303, 307, 308) and target:
                return urljoin(url, target)
            if answer.status >= 400:
                page.error = f"http_{answer.status}"
                page.data = answer.read(200_000)
                return None
            self._body(answer, page, deadline)
        finally:
            connection.close()
        return None

    def _body(self, answer: http.client.HTTPResponse, page: Fetched, deadline: float) -> None:
        digest = hashlib.sha256()
        parts: list[bytes] = []
        size = 0
        while chunk := answer.read(1 << 16):
            size += len(chunk)
            if size > self.max_bytes or time.monotonic() > deadline:
                page.error, page.size = "too_big" if size > self.max_bytes else "too_slow", size
                page.data = b"".join(parts)[:1_000_000]
                return
            digest.update(chunk)
            if size <= KEPT:
                parts.append(chunk)
        page.data, page.size, page.sha256, page.complete = b"".join(parts), size, digest.hexdigest(), True


def _quoted(path: str) -> str:
    return "".join(c if 32 < ord(c) < 127 else "".join(f"%{b:02X}" for b in c.encode()) for c in path)


class _Refused(Exception):
    pass
