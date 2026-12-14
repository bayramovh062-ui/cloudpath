"""Tests for the LAMBDA-CONFIG-UPDATE rule.

The rule fires when a non-admin principal can change a Lambda function's
configuration (lambda:UpdateFunctionConfiguration) but NOT its code, and the
function runs as an effective-admin role. A malicious layer or a changed
handler/environment is enough to run attacker code with the role's rights.
"""
import json
from pathlib import Path

from cloudpath.analyze import analyze
from cloudpath.fixes import verify
from cloudpath.parser import build_account, load_account

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "scenario_a_lambda_privesc.json"
BASIC_ROLE = "arn:aws:iam::111122223333:role/lambda-basic-role"
CONFIG_ONLY = "lambda:UpdateFunctionConfiguration"


def raw():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def config_only_raw():
    """Scenario A with lambda:UpdateFunctionCode removed from the developers group."""
    data = raw()
    actions = data["GroupDetailList"][0]["GroupPolicyList"][0]["PolicyDocument"]["Statement"][0]["Action"]
    actions.remove("lambda:UpdateFunctionCode")
    return data


def test_config_only_permission_triggers_config_rule():
    findings = analyze(build_account(config_only_raw()))
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "LAMBDA-CONFIG-UPDATE"
    assert f.severity == "critical"
    assert f.attacker == "dev-ali"
    assert f.path == ["dev-ali", "report-generator", "lambda-admin-role"]
    assert f.evidence["granted_actions"] == [CONFIG_ONLY]
    assert f.evidence["function_arn"].endswith("function:report-generator")


def test_code_permission_does_not_double_report():
    # Scenario A grants both UpdateFunctionCode and UpdateFunctionConfiguration:
    # the path must be reported once, by LAMBDA-CODE-UPDATE, not twice.
    findings = analyze(load_account(FIXTURE))
    assert [f.rule_id for f in findings] == ["LAMBDA-CODE-UPDATE"]


def test_no_config_permission_no_finding():
    data = raw()
    actions = data["GroupDetailList"][0]["GroupPolicyList"][0]["PolicyDocument"]["Statement"][0]["Action"]
    actions.remove("lambda:UpdateFunctionCode")
    actions.remove(CONFIG_ONLY)
    assert analyze(build_account(data)) == []


def test_non_admin_function_role_no_finding():
    # Config-only access remains, but the function no longer runs as an admin role.
    data = config_only_raw()
    data["LambdaFunctions"][0]["Role"] = BASIC_ROLE
    assert analyze(build_account(data)) == []


def test_verify_removes_config_path():
    result = verify(config_only_raw())
    assert [f.rule_id for f in result["before"]] == ["LAMBDA-CONFIG-UPDATE"]
    assert result["after"] == []
    assert result["score_before"] == 10
    assert result["score_after"] == 0
    # The guardrail must deny the configuration action, not the code action.
    guardrail = result["fixed_raw"]["UserDetailList"]
    dev = next(u for u in guardrail if u["UserName"] == "dev-ali")
    doc = dev["UserPolicyList"][-1]["PolicyDocument"]
    assert doc["Statement"][0]["Action"] == [CONFIG_ONLY]
