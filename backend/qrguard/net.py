"""Optional live checks. Only used when the caller asks for live mode.

Safety rules:
- never render the page or run JavaScript: we send a GET and read only the status
  line and headers, then close the connection without reading the body;
- follow at most MAX_HOPS redirects, with a short timeout;
- before every request the hostname is resolved EXACTLY ONCE, every returned
  address must be public (loopback, private, link-local, reserved... are
  refused), and the TCP/TLS connection is then made to that validated IP —
  never to a second, uncontrolled DNS answer (no DNS-rebinding window);
- the original hostname is preserved in the Host header and, for HTTPS, as the
  TLS server name (SNI) used for certificate verification;
- every redirect hop goes through the same resolve-validate-connect pipeline,
  so a redirect cannot smuggle the request to an internal address.

Known limitation: domain_age_days() queries the fixed, trusted host rdap.org
through httpx (not user-controlled input); its own DNS is not pinned here.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import httpx

MAX_HOPS = 5
TIMEOUT = 5.0
HEADERS = {"User-Agent": "CloudPath-QRGuard/0.1 (security check; no page rendering)"}
REDIRECT_CODES = {301, 302, 303, 307, 308}


def _resolve_ips(host: str) -> list[str] | None:
    """One DNS lookup. Returns the address list, or None if unresolvable."""
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return None
    return [info[4][0].split("%")[0] for info in infos]


def is_public_host(host: str) -> bool | None:
    """True if every resolved address is public, False if any is not, None if unresolvable."""
    ips = _resolve_ips(host)
    if ips is None or not ips:
        return None
    try:
        return all(ipaddress.ip_address(ip).is_global for ip in ips)
    except ValueError:
        return False


def _ip_literal(host: str) -> str | None:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


def _host_header(host: str, port: int, scheme: str) -> str:
    """Host header value: original hostname (bracketed IPv6) + non-default port."""
    default = 443 if scheme == "https" else 80
    name = f"[{host}]" if ":" in host else host
    return name if port == default else f"{name}:{port}"


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to a pre-validated IP while keeping the real hostname for SNI
    and certificate verification (http.client would otherwise use the IP)."""

    def __init__(self, ip: str, port: int, server_hostname: str, timeout: float):
        super().__init__(ip, port, timeout=timeout)
        self._sni_hostname = server_hostname
        # Default context: CERT_REQUIRED + check_hostname — verification stays on.
        self._pinned_context = ssl.create_default_context()

    def connect(self):
        self.sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._pinned_context.wrap_socket(
            self.sock, server_hostname=self._sni_hostname
        )


def _open_connection(scheme: str, ip: str, port: int, sni_host: str):
    if scheme == "https":
        return _PinnedHTTPSConnection(ip, port, sni_host, TIMEOUT)
    return http.client.HTTPConnection(ip, port, timeout=TIMEOUT)


def _fetch_once(url: str) -> tuple[str, int | None, str | None]:
    """One resolve-validate-connect request.

    Returns (kind, status, location) where kind is:
      "ok"     - a response status line was received
      "blocked"- a resolved/literal address is not public (SSRF guard)
      "dns"    - the hostname could not be resolved
      "error"  - connection/request failed
    """
    p = urlparse(url)
    host = p.hostname or ""
    try:
        port = p.port or (443 if p.scheme == "https" else 80)
    except ValueError:
        return "error", None, None

    literal = _ip_literal(host)
    if literal is not None:
        ips = [literal]
    else:
        ips = _resolve_ips(host)
        if ips is None or not ips:
            return "dns", None, None
    try:
        public = all(ipaddress.ip_address(ip).is_global for ip in ips)
    except ValueError:
        return "blocked", None, None  # malformed resolver answer: refuse
    if not public:
        return "blocked", None, None

    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    headers = dict(HEADERS)
    headers["Host"] = _host_header(host, port, p.scheme)

    for ip in dict.fromkeys(ips):  # dedupe, keep resolver order
        conn = _open_connection(p.scheme, ip, port, host)
        try:
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            status, location = resp.status, resp.getheader("location")
            resp.close()
            conn.close()
            return "ok", status, location
        except (OSError, http.client.HTTPException, UnicodeError):
            continue
    return "error", None, None


def follow_redirects(url: str) -> tuple[list[str], bool, str | None]:
    """Return (chain of urls including the first, blocked_by_ssrf_guard, error_text)."""
    chain, current = [url], url
    for _ in range(MAX_HOPS + 1):
        kind, status, location = _fetch_once(current)
        if kind == "blocked":
            return chain, True, None
        if kind == "dns":
            return chain, False, "Domen tapılmadı"
        if kind == "error":
            return chain, False, "Sorğu uğursuz oldu"
        if status not in REDIRECT_CODES or not location:
            return chain, False, None
        nxt = urljoin(current, location)
        if urlparse(nxt).scheme not in ("http", "https"):
            return chain, False, "Qeyri-http yönləndirmə"
        chain.append(nxt)
        current = nxt
    return chain, False, "Çox sıçrayış"


def domain_age_days(domain: str) -> int | None:
    """Age from public RDAP data, or None if it cannot be determined."""
    try:
        data = httpx.get(f"https://rdap.org/domain/{domain}", timeout=TIMEOUT,
                         follow_redirects=True, headers=HEADERS).json()
        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                created = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                return max(0, (datetime.now(timezone.utc) - created).days)
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        pass
    return None
