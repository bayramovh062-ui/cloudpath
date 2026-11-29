import pytest
from fastapi.testclient import TestClient

from api import FIXTURES, app
from qrguard.analyze import analyze_url, defang
from qrguard.net import follow_redirects, is_public_host
from qrguard.service import check_url, evaluate

client = TestClient(app)
LINKS = FIXTURES / "qr_links.json"


def test_fixture_set_has_no_false_positives_and_no_misses():
    """Measured, not assumed: every benign link stays safe, every suspicious one is flagged."""
    result = evaluate(LINKS)
    assert result["benign_total"] == 20 and result["suspicious_total"] == 20
    assert result["false_positives"] == []
    assert result["missed"] == []


def test_official_domains_are_not_brand_impersonation():
    for url in ("https://aws.amazon.com/console/", "https://login.microsoftonline.com/", "https://www.kapitalbank.az/"):
        result = analyze_url(url)
        assert result["verdict"] == "safe", url
        assert any("Brend təqlidi: aşkarlanmadı" in c["label"] for c in result["checks"])


def test_lookalike_domain_is_flagged_as_brand_impersonation():
    result = analyze_url("https://paypa1-secure.com/signin")
    assert result["verdict"] != "safe"
    assert any("PayPal" in c["label"] and c["status"] == "bad" for c in result["checks"])


def test_shortener_is_never_safe_offline():
    """The destination is hidden, so we must not call it safe without following it."""
    assert analyze_url("https://bit.ly/3xYzAbC")["verdict"] != "safe"


def test_new_domain_raises_the_score():
    old = analyze_url("https://example.org/", domain_age_days=4000)
    new = analyze_url("https://example.org/", domain_age_days=3)
    assert old["verdict"] == "safe"
    assert new["verdict"] != "safe" and new["score"] > old["score"]


def test_private_and_ip_links_are_danger():
    result = analyze_url("http://192.168.1.1/admin")
    assert result["verdict"] == "danger"
    assert any(c["status"] == "bad" and "IP" in c["label"] for c in result["checks"])


def test_blocked_redirect_is_reported():
    url = "https://example.org/r"
    result = analyze_url(url, chain=[url], blocked=True)
    assert result["verdict"] != "safe"
    assert any("bloklandı" in c["label"] for c in result["checks"])


def test_defang_never_leaves_a_clickable_link():
    out = defang("https://evil-site.top/login?x=1")
    assert out == "hxxps://evil-site[.]top/login?x=1"
    assert "://" in out and "https" not in out


def test_chain_is_returned_defanged():
    result = analyze_url("https://bit.ly/x", chain=["https://bit.ly/x", "https://aws-login-verify.xyz/"])
    assert len(result["chain"]) == 2
    assert all("[.]" in hop["url"] and hop["url"].startswith("hxxp") for hop in result["chain"])


@pytest.mark.parametrize("bad", ["ftp://example.com", "javascript:alert(1)", "not a url", "https://", "http://host:99999"])
def test_invalid_links_are_rejected(bad):
    with pytest.raises(ValueError):
        check_url(bad)


# SSRF guard: these need no network, loopback/private literals are refused before any request.
@pytest.mark.parametrize("host", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254"])
def test_non_public_hosts_are_not_public(host):
    assert is_public_host(host) is False


def test_follow_redirects_refuses_internal_address_without_requesting():
    chain, blocked, error = follow_redirects("http://169.254.169.254/latest/meta-data/")
    assert blocked is True and error is None
    assert chain == ["http://169.254.169.254/latest/meta-data/"]


# API
def test_qr_check_endpoint_shape():
    data = client.post("/qr/check", json={"url": "https://aws-signin-verify.xyz/auth/login"}).json()
    assert data["verdict"] == "danger"
    assert 0 <= data["score"] <= 100
    assert data["url_defanged"].startswith("hxxps://")
    assert data["checks"] and all(c["status"] in {"ok", "warn", "bad", "skip"} for c in data["checks"])
    assert isinstance(data["explanation"], str) and isinstance(data["chain"], list)


def test_qr_check_endpoint_rejects_bad_input():
    assert client.post("/qr/check", json={"url": "javascript:alert(1)"}).status_code == 422
    assert client.post("/qr/check", json={"url": ""}).status_code == 422


def test_qr_decode_rejects_non_images_cleanly():
    """Either opencv is missing or the bytes are not an image: both must be a clean 422."""
    assert client.post("/qr/decode", content=b"").status_code == 422
    assert client.post("/qr/decode", content=b"definitely not an image").status_code == 422


def test_results_include_measured_qr_guard():
    qr = client.get("/results").json()["qr_guard"]
    assert qr["suspicious_detected"] == qr["suspicious_total"]
    assert qr["benign_ok"] == qr["benign_total"]
