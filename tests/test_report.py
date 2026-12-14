"""Phase G: JSON/Markdown report export and before/after policy diff."""
import json
from pathlib import Path

from api import app
from cloudpath.policy_diff import diff_policies
from cloudpath.report import build_json_report, build_markdown_report
from cloudpath.viewmodel import analyze_raw, verify_raw
from fastapi.testclient import TestClient

client = TestClient(app)
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"

SECRET_VALUE = "S3CR3T-DUMMY-9f8e7d6c"


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


# ---------- policy_diff ----------

def _p(name, doc=None):
    return {"PolicyName": name, "PolicyDocument": doc if doc is not None else {"Version": "2012-10-17", "Statement": []}}


def test_diff_added_policy():
    diff = diff_policies([_p("old")], [_p("old"), _p("guard")])
    assert diff == [{"change": "added", "policy_name": "guard", "after": _p("guard")["PolicyDocument"]}]


def test_diff_removed_policy():
    diff = diff_policies([_p("old"), _p("gone")], [_p("old")])
    assert [d["change"] for d in diff] == ["removed"]
    assert diff[0]["policy_name"] == "gone"


def test_diff_changed_policy():
    before = _p("p", {"Statement": [{"Effect": "Allow"}]})
    after = _p("p", {"Statement": [{"Effect": "Deny"}]})
    diff = diff_policies([before], [after])
    assert diff[0]["change"] == "changed"
    assert diff[0]["before"]["Statement"][0]["Effect"] == "Allow"
    assert diff[0]["after"]["Statement"][0]["Effect"] == "Deny"


def test_diff_no_change_and_missing():
    assert diff_policies([_p("a")], [_p("a")]) == []
    assert diff_policies([], []) == []
    assert diff_policies(None, None) == []


# ---------- JSON report ----------

def test_json_report_all_findings_valid():
    result = analyze_raw(load("scenario_a_lambda_privesc.json"))
    report = build_json_report(result)
    json.dumps(report)  # must be serializable
    assert report["scope"]["kind"] == "all"
    assert report["scope"]["reported_findings"] == report["scope"]["total_findings"] == 1
    f = report["findings"][0]
    assert f["id"] == "f1" and f["rule_id"] == "LAMBDA-CODE-UPDATE"
    assert f["remediation"] == "automatic"
    assert f["evidence"] and f["replay"]
    assert report["summary"]["risk_score"] == result["summary"]["risk_score"]
    assert report["limitations"]


def test_json_report_filtered_scope():
    result = analyze_raw(load("scenario_b_iam_permissions.json"))
    ids = [f["id"] for f in result["findings"]][:1]
    report = build_json_report(result, ids)
    assert report["scope"]["kind"] == "filtered"
    assert report["scope"]["finding_ids"] == ids
    assert len(report["findings"]) == 1
    # unknown ids are simply absent — nothing is invented
    report2 = build_json_report(result, ["f999"])
    assert report2["findings"] == []
    assert report2["scope"]["reported_findings"] == 0


def test_json_report_marks_manual_remediation():
    result = analyze_raw(load("scenario_j_lambda_env_secrets.json"))
    report = build_json_report(result)
    f = report["findings"][0]
    assert f["remediation"] == "manual"
    assert f["policy"] is None


def test_json_report_never_leaks_env_secret_value():
    raw = load("scenario_j_lambda_env_secrets.json")
    # confirm the fixture really carries the dummy value server-side
    raw["LambdaFunctions"][0]["Environment"]["Variables"]["DB_PASSWORD"] = SECRET_VALUE
    result = analyze_raw(raw)
    report = build_json_report(result)
    blob = json.dumps(report, ensure_ascii=False)
    assert SECRET_VALUE not in blob
    md = build_markdown_report(result)
    assert SECRET_VALUE not in md


# ---------- Markdown report ----------

def test_markdown_report_structure():
    result = analyze_raw(load("scenario_l_s3_public.json"))
    md = build_markdown_report(result)
    assert md.startswith("# CloudPath")
    assert "## Xülasə" in md and "## Tapıntılar" in md and "## Məhdudiyyətlər" in md
    assert "S3-PUBLIC-BUCKET" in md
    assert "Manual remediation" in md  # S3 findings are manual
    assert "Risk balı" in md


def test_markdown_escapes_pipes_in_user_text():
    result = analyze_raw(load("scenario_a_lambda_privesc.json"))
    result["findings"][0]["title"] = "ad | pipe"
    md = build_markdown_report(result, ["f1"])
    assert "ad \\| pipe" in md


def test_markdown_filtered_scope_stated():
    result = analyze_raw(load("scenario_b_iam_permissions.json"))
    ids = [f["id"] for f in result["findings"]]
    md_all = build_markdown_report(result)
    md_one = build_markdown_report(result, ids[:1])
    assert "bütün tapıntılar" in md_all
    assert "filtrlənmiş" in md_one
    assert md_one.count("#### [") == 1


def test_markdown_empty_findings():
    result = analyze_raw(load("scenario_c_clean.json"))
    md = build_markdown_report(result)
    assert "Tapıntı yoxdur" in md


# ---------- /report endpoint ----------

def test_report_endpoint_json_and_md():
    result = analyze_raw(load("scenario_a_lambda_privesc.json"))
    r = client.post("/report", json={"result": result, "format": "json"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/json")
    assert "attachment" in r.headers["content-disposition"]
    body = r.json()
    assert body["tool"] == "CloudPath" and len(body["findings"]) == 1

    r = client.post("/report", json={"result": result, "format": "md"})
    assert r.status_code == 200
    assert "text/markdown" in r.headers["content-type"]
    assert r.text.startswith("# CloudPath")


def test_report_endpoint_filtered_and_bad_format():
    result = analyze_raw(load("scenario_b_iam_permissions.json"))
    ids = [f["id"] for f in result["findings"]]
    r = client.post("/report", json={"result": result, "finding_ids": ids[:1], "format": "json"})
    assert len(r.json()["findings"]) == 1
    assert r.json()["scope"]["kind"] == "filtered"
    r = client.post("/report", json={"result": result, "format": "xml"})
    assert r.status_code == 422


# ---------- verify_raw guardrail diffs ----------

def test_verify_guardrail_carries_policy_diff():
    raw = load("scenario_b_iam_permissions.json")
    out = verify_raw(raw)
    assert out["guardrails"], "expected at least one guardrail"
    for g in out["guardrails"]:
        assert "diff" in g
        # the guardrail is always an appended policy -> an 'added' entry
        assert any(d["change"] == "added" and d["policy_name"] == g["policy_name"] for d in g["diff"])


def test_manual_findings_produce_no_guardrail_or_diff():
    raw = load("scenario_j_lambda_env_secrets.json")
    out = verify_raw(raw)
    assert out["guardrails"] == []
    assert out["after"]["summary"]["findings"] == 1  # still open
    assert out["after"]["findings"][0]["manual_remediation"] is True
    assert out["after"]["findings"][0]["policy"] is None


def test_mixed_scenario_diff_only_for_guardrailed_principal():
    # scenario_f has one PASSROLE-EC2 finding -> guardrail on the attacker role
    out = verify_raw(load("scenario_f_passrole_ec2.json"))
    assert len(out["guardrails"]) == 1
    g = out["guardrails"][0]
    assert g["principal"] == "deploy-ci"
    added = [d for d in g["diff"] if d["change"] == "added"]
    assert len(added) == 1
    assert added[0]["after"] == g["policy"]
