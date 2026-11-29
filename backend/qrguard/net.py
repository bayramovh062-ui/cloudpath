"""Optional live checks. Only used when the caller asks for live mode.

Safety rules:
- never render the page or run JavaScript: we send a GET and read only the status
  line and headers, then close the connection without reading the body;
- follow at most MAX_HOPS redirects, with a short timeout;
- before every request, resolve the host and refuse if ANY address is not public
  (loopback, private, link-local, reserved...), so a link cannot make us touch
  the internal network (SSRF).

Known limitation: DNS is resolved once for the check and again by the HTTP client,
so a DNS-rebinding attacker could in theory differ between the two. Run live mode
from a network that cannot reach internal services if this matters.
"""
from __future__ import annotations

import ipaddress
import socket
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import httpx

MAX_HOPS = 5
TIMEOUT = 5.0
HEADERS = {"User-Agent": "CloudPath-QRGuard/0.1 (security check; no page rendering)"}
REDIRECT_CODES = {301, 302, 303, 307, 308}


def is_public_host(host: str) -> bool | None:
    """True if every resolved address is public, False if any is not, None if unresolvable."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return None
    return all(ipaddress.ip_address(info[4][0].split("%")[0]).is_global for info in infos)


def follow_redirects(url: str) -> tuple[list[str], bool, str | None]:
    """Return (chain of urls including the first, blocked_by_ssrf_guard, error_text)."""
    chain, current = [url], url
    with httpx.Client(follow_redirects=False, timeout=TIMEOUT, headers=HEADERS) as client:
        for _ in range(MAX_HOPS + 1):
            host = urlparse(current).hostname or ""
            public = is_public_host(host)
            if public is False:
                return chain, True, None
            if public is None:
                return chain, False, "Domen tapılmadı"
            try:
                with client.stream("GET", current) as response:  # body is never read
                    status, location = response.status_code, response.headers.get("location")
            except httpx.HTTPError:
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
