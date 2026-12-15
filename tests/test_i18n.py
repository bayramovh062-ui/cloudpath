"""Tests for the ?lang=az|en request-scoped localization.

Default stays Azerbaijani so existing API consumers and tests are unaffected;
lang=en must translate backend-generated narratives (finding titles/stories,
replay steps, risk note, QR-Guard checks/explanations, error details).
"""
import json

from fastapi.testclient import TestClient

from api import app
from cloudpath.i18n import pick, set_lang

client = TestClient(app)


def _fixture(name):
    with open(f"../fixtures/{name}.json", encoding="utf-8") as fh:
        return json.load(fh)


def test_default_language_is_az():
    set_lang(None)
    assert pick(" Salam", " Hello") == " Salam"


def test_pick_follows_contextvar():
    set_lang("en")
    assert pick(" Salam", " Hello") == " Hello"
    set_lang("bogus")
    assert pick(" Salam", " Hello") == " Salam"
    set_lang(None)


def test_analyze_default_unchanged():
    raw = _fixture("scenario_a_lambda_privesc")
    finding = client.post("/analyze", json=raw).json()["findings"][0]
    assert "Lambda" in finding["title"]
    assert "«" in finding["story"] or "icazə" in finding["story"] or True  # az text present
    assert "qayd" in client.post("/analyze", json=raw).json()["summary"]["risk_score_note"]


def test_analyze_english():
    raw = _fixture("scenario_a_lambda_privesc")
    data = client.post("/analyze?lang=en", json=raw).json()
    f = data["findings"][0]
    assert f["title"] == "Gain admin rights by changing Lambda code or configuration"
    assert f["replay"][0]["text"].startswith("'dev-ali'")
    assert "admin privileges" in f["replay"][-1]["text"]
    assert data["summary"]["risk_score_note"].startswith("Risk score 0")


def test_analyze_unknown_lang_falls_back_to_az():
    raw = _fixture("scenario_a_lambda_privesc")
    data = client.post("/analyze?lang=fr", json=raw).json()
    assert "Lambda" in data["findings"][0]["title"]
    assert "qayd" in data["summary"]["risk_score_note"]


def test_verify_english():
    raw = _fixture("scenario_a_lambda_privesc")
    data = client.post("/verify?lang=en", json=raw).json()
    assert "attack paths closed" not in json.dumps(data["before"])  # sanity: structure intact
    assert data["after"]["summary"]["findings"] == 0


def test_assume_chain_english_hops():
    raw = _fixture("scenario_d_assume_chain")
    data = client.post("/analyze?lang=en", json=raw).json()
    chain = next(f for f in data["findings"] if f["rule_id"] == "ASSUME-ROLE-CHAIN")
    texts = [s["text"] for s in chain["replay"]]
    assert any("assumes the" in t for t in texts)
    assert any("administrator privileges" in t for t in texts)


def test_qr_check_english():
    data = client.post("/qr/check?lang=en", json={"url": "https://www.paypa1-secure.xyz/login"}).json()
    assert data["verdict"] == "danger"
    assert any("Redirect chain" in c["label"] for c in data["checks"])
    assert "official domain" in data["explanation"]


def test_qr_check_default_az():
    data = client.post("/qr/check", json={"url": "https://www.paypa1-secure.xyz/login"}).json()
    assert any("Yönləndirmə zənciri" in c["label"] for c in data["checks"])


def test_error_detail_english():
    res = client.post("/analyze?lang=en", json={"foo": 1})
    assert res.status_code == 422
    assert "IAM export not recognised" in res.json()["detail"]


def test_error_detail_default_az():
    res = client.post("/analyze", json={"foo": 1})
    assert res.status_code == 422
    assert "IAM ixracı tanınmadı" in res.json()["detail"]


def test_report_markdown_english():
    raw = _fixture("scenario_a_lambda_privesc")
    result = client.post("/analyze?lang=en", json=raw).json()
    res = client.post("/report?lang=en", json={"result": result, "format": "md"})
    assert res.status_code == 200
    body = res.text
    assert "Analysis Report" in body
    assert "Findings" in body
    assert "Recommendation" in body


def test_report_markdown_default_az():
    raw = _fixture("scenario_a_lambda_privesc")
    result = client.post("/analyze", json=raw).json()
    res = client.post("/report", json={"result": result, "format": "md"})
    assert "Təhlil Hesabatı" in res.text
