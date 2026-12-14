"""Phase D regression tests: DNS pinning, SSRF guard and redirect revalidation.

All network access is mocked: socket.getaddrinfo returns canned answers and
socket.create_connection returns FakeSocket objects that capture the request
bytes and replay a canned HTTP response. No real connections are made.
"""
import importlib
import io
import socket
import ssl

import pytest
from fastapi.testclient import TestClient

import api as api_module
from qrguard import net

PUBLIC_V4 = "93.184.216.34"
PRIVATE_V4 = "10.0.0.7"
PUBLIC_V6 = "2606:4700:4700::1111"
PRIVATE_V6 = "fd00::1"


def addrinfo(ip, port=0):
    """Minimal getaddrinfo()-shaped answer for one address."""
    if ":" in ip:
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, port, 0, 0))]
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]


class FakeSocket:
    """Enough of a socket for http.client: captures sent bytes, replays a
    canned HTTP response through makefile()."""

    def __init__(self, response: bytes, sink: list):
        self._fp = io.BytesIO(response)
        self._sink = sink

    def sendall(self, data):
        self._sink.append(data)

    def send(self, data):
        self._sink.append(data)
        return len(data)

    def makefile(self, mode="rb", *args, **kwargs):
        return self._fp

    def settimeout(self, timeout):
        pass

    def setsockopt(self, *args, **kwargs):
        pass

    def close(self):
        pass


class FakeTLSContext:
    """Stands in for ssl.SSLContext: records server_hostname, returns the socket."""

    def __init__(self):
        self.sni = []

    def wrap_socket(self, sock, server_hostname=None, **kwargs):
        self.sni.append(server_hostname)
        return sock


@pytest.fixture
def net_mock(monkeypatch):
    """Patch DNS and TCP connect. Returns a recorder with dns/conn/sni/sent."""
    rec = {"dns": [], "conn": [], "sni": [], "sent": []}
    dns_answers = {}
    responses = []

    def set_dns(host, ips):
        dns_answers[host] = [a for ip in ips for a in addrinfo(ip)]

    def add_response(raw):
        """Queue a canned HTTP response, or an Exception to raise on connect."""
        responses.append(raw)

    def fake_getaddrinfo(host, port, *args, **kwargs):
        rec["dns"].append(host)
        if host not in dns_answers:
            raise socket.gaierror("name or service not known")
        return dns_answers[host]

    def fake_create_connection(address, timeout=None, source_address=None):
        rec["conn"].append(address)
        if not responses:
            raise OSError("no canned response left")
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return FakeSocket(item, rec["sent"])

    ctx = FakeTLSContext()
    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    monkeypatch.setattr(ssl, "create_default_context", lambda *a, **k: ctx)
    rec["ctx"] = ctx
    rec["set_dns"] = set_dns
    rec["add_response"] = add_response
    return rec


OK = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"


def redirect_to(location: str) -> bytes:
    return (
        b"HTTP/1.1 302 Found\r\nLocation: " + location.encode() + b"\r\nContent-Length: 0\r\n\r\n"
    )


# --- DNS pinning -------------------------------------------------------------


def test_https_connects_to_validated_ip_with_host_and_sni(net_mock):
    net_mock["set_dns"]("example.com", [PUBLIC_V4])
    net_mock["add_response"](OK)

    chain, blocked, error = net.follow_redirects("https://example.com/some/path?q=1")

    assert (blocked, error) == (False, None)
    assert chain == ["https://example.com/some/path?q=1"]
    # Exactly one DNS lookup, and the connection went to THAT ip:port.
    assert net_mock["dns"] == ["example.com"]
    assert net_mock["conn"] == [(PUBLIC_V4, 443)]
    # Host header keeps the original hostname, not the IP.
    sent = b"".join(net_mock["sent"]).decode("latin-1")
    assert "Host: example.com\r\n" in sent
    assert f"Host: {PUBLIC_V4}" not in sent
    # TLS SNI / certificate hostname is the original hostname.
    assert net_mock["ctx"].sni == ["example.com"]


def test_dns_rebinding_second_answer_is_never_used(net_mock, monkeypatch):
    """If the implementation resolved twice, the second (private) answer would
    be used for the connection. It must not happen."""
    answers = iter([addrinfo(PUBLIC_V4), addrinfo(PRIVATE_V4)])

    def flipping_getaddrinfo(host, port, *a, **k):
        net_mock["dns"].append(host)
        try:
            return next(answers)
        except StopIteration:
            raise socket.gaierror("no more answers")

    monkeypatch.setattr(socket, "getaddrinfo", flipping_getaddrinfo)
    net_mock["add_response"](OK)

    chain, blocked, error = net.follow_redirects("http://rebind.example/")

    assert (blocked, error) == (False, None)
    assert net_mock["dns"] == ["rebind.example"]  # resolved exactly once
    assert net_mock["conn"] == [(PUBLIC_V4, 80)]  # connected to the validated ip


def test_private_resolution_blocks_before_any_connection(net_mock):
    net_mock["set_dns"]("internal.corp", [PRIVATE_V4])
    net_mock["add_response"](OK)

    chain, blocked, error = net.follow_redirects("http://internal.corp/")

    assert blocked is True and error is None
    assert net_mock["conn"] == []  # nothing was ever connected


def test_mixed_public_private_resolution_is_blocked(net_mock):
    # ALL resolved addresses must be public; one private answer poisons the host.
    net_mock["set_dns"]("sneaky.example", [PUBLIC_V4, PRIVATE_V4])
    net_mock["add_response"](OK)

    _, blocked, _ = net.follow_redirects("http://sneaky.example/")
    assert blocked is True
    assert net_mock["conn"] == []


def test_ipv6_public_and_private(net_mock):
    net_mock["set_dns"]("v6.example", [PUBLIC_V6])
    net_mock["add_response"](OK)
    _, blocked, _ = net.follow_redirects("http://v6.example/")
    assert blocked is False
    assert net_mock["conn"] == [(PUBLIC_V6, 80)]

    net_mock["set_dns"]("v6private.example", [PRIVATE_V6])
    _, blocked, _ = net.follow_redirects("http://v6private.example/")
    assert blocked is True


def test_ip_literals_are_checked_without_dns(net_mock):
    for literal, expected_blocked in (
        ("http://127.0.0.1/", True),
        ("http://10.1.2.3/", True),
        ("http://169.254.169.254/latest/meta-data/", True),
        ("http://[::1]/", True),
        ("http://8.8.8.8/", False),
    ):
        net_mock["conn"].clear()
        net_mock["dns"].clear()
        net_mock["add_response"](OK)
        _, blocked, _ = net.follow_redirects(literal)
        assert blocked is expected_blocked, literal
        if expected_blocked:
            assert net_mock["conn"] == []
            assert net_mock["dns"] == []  # literals need no lookup


def test_dns_failure_is_reported_not_connected(net_mock):
    net_mock["add_response"](OK)
    _, blocked, error = net.follow_redirects("http://no-such-host.invalid/")
    assert blocked is False and error == "Domen tapılmadı"
    assert net_mock["conn"] == []


def test_malformed_dns_answer_is_blocked(net_mock, monkeypatch):
    def bad_getaddrinfo(host, port, *a, **k):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("not-an-ip", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", bad_getaddrinfo)
    _, blocked, _ = net.follow_redirects("http://weird.example/")
    assert blocked is True
    assert net_mock["conn"] == []


def test_failed_first_ip_falls_back_to_next_validated_ip(net_mock):
    net_mock["set_dns"]("multi.example", [PUBLIC_V4, "8.8.8.8"])
    net_mock["add_response"](OSError("connection refused"))
    net_mock["add_response"](OK)

    _, blocked, error = net.follow_redirects("http://multi.example/")

    assert (blocked, error) == (False, None)
    assert net_mock["conn"] == [(PUBLIC_V4, 80), ("8.8.8.8", 80)]


# --- Redirect validation -----------------------------------------------------


def test_public_to_public_redirect_chain(net_mock):
    net_mock["set_dns"]("a.example", [PUBLIC_V4])
    net_mock["set_dns"]("b.example", ["8.8.4.4"])
    net_mock["add_response"](redirect_to("http://b.example/final"))
    net_mock["add_response"](OK)

    chain, blocked, error = net.follow_redirects("http://a.example/start")

    assert blocked is False and error is None
    assert chain == ["http://a.example/start", "http://b.example/final"]
    assert net_mock["conn"] == [(PUBLIC_V4, 80), ("8.8.4.4", 80)]
    assert net_mock["dns"] == ["a.example", "b.example"]  # each hop resolved once


def test_redirect_to_private_ip_is_blocked(net_mock):
    net_mock["set_dns"]("a.example", [PUBLIC_V4])
    net_mock["add_response"](redirect_to("http://10.9.9.9/internal"))

    chain, blocked, error = net.follow_redirects("http://a.example/")

    assert blocked is True and error is None
    assert chain == ["http://a.example/", "http://10.9.9.9/internal"]
    assert net_mock["conn"] == [(PUBLIC_V4, 80)]  # second hop never connected


def test_redirect_to_localhost_hostname_is_blocked(net_mock):
    net_mock["set_dns"]("a.example", [PUBLIC_V4])
    net_mock["set_dns"]("localhost", [PRIVATE_V4])
    net_mock["add_response"](redirect_to("http://localhost:8080/admin"))

    _, blocked, _ = net.follow_redirects("http://a.example/")
    assert blocked is True
    assert net_mock["conn"] == [(PUBLIC_V4, 80)]


def test_redirect_to_metadata_endpoint_is_blocked(net_mock):
    net_mock["set_dns"]("a.example", [PUBLIC_V4])
    net_mock["add_response"](redirect_to("http://169.254.169.254/latest/meta-data/"))

    _, blocked, _ = net.follow_redirects("http://a.example/")
    assert blocked is True
    assert net_mock["conn"] == [(PUBLIC_V4, 80)]


def test_redirect_loop_is_cut_off(net_mock):
    net_mock["set_dns"]("loop.example", [PUBLIC_V4])
    for _ in range(net.MAX_HOPS + 1):
        net_mock["add_response"](redirect_to("http://loop.example/again"))

    chain, blocked, error = net.follow_redirects("http://loop.example/")

    assert blocked is False and error == "Çox sıçrayış"
    assert len(chain) == net.MAX_HOPS + 2
    assert net_mock["conn"] == [(PUBLIC_V4, 80)] * (net.MAX_HOPS + 1)


def test_rebinding_during_redirect_is_revalidated(net_mock, monkeypatch):
    """Second hop resolves to a private address: must be blocked even though
    the first hop was public."""
    net_mock["set_dns"]("a.example", [PUBLIC_V4])
    net_mock["set_dns"]("evil.example", [PRIVATE_V4])
    net_mock["add_response"](redirect_to("http://evil.example/"))

    _, blocked, _ = net.follow_redirects("http://a.example/")
    assert blocked is True
    assert net_mock["conn"] == [(PUBLIC_V4, 80)]
    assert net_mock["dns"] == ["a.example", "evil.example"]


def test_non_http_redirect_scheme_rejected(net_mock):
    net_mock["set_dns"]("a.example", [PUBLIC_V4])
    net_mock["add_response"](redirect_to("file:///etc/passwd"))

    _, blocked, error = net.follow_redirects("http://a.example/")
    assert blocked is False and error == "Qeyri-http yönləndirmə"


# --- ALLOW_LIVE configuration -------------------------------------------------


def _reload_api(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("ALLOW_LIVE", raising=False)
    else:
        monkeypatch.setenv("ALLOW_LIVE", value)
    return importlib.reload(api_module)


@pytest.mark.parametrize("value", [None, "0", "", "bogus", "true", "2"])
def test_allow_live_disabled_by_default_and_invalid(monkeypatch, value):
    mod = _reload_api(monkeypatch, value)
    assert mod.ALLOW_LIVE is False


def test_allow_live_requires_explicit_one(monkeypatch):
    mod = _reload_api(monkeypatch, "1")
    assert mod.ALLOW_LIVE is True


def test_live_check_is_inert_when_allow_live_off(monkeypatch):
    """live=true must degrade to the normal offline analysis when disabled."""
    mod = _reload_api(monkeypatch, None)
    client = TestClient(mod.app)
    data = client.post("/qr/check", json={
        "url": "https://example.com/", "live": True,
    }).json()
    # No network was possible: redirect chain was not followed.
    assert any("offline rejim" in c["label"] for c in data["checks"])
    assert data["chain"] == []
