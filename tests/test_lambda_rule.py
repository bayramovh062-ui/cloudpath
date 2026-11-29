import json
from pathlib import Path

from cloudpath.analyze import analyze
from cloudpath.graph import build_graph
from cloudpath.parser import build_account, load_account

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "scenario_a_lambda_privesc.json"
DEV = "arn:aws:iam::111122223333:user/dev-ali"
ANALYST = "arn:aws:iam::111122223333:user/analyst-leyla"
REPORT_FN = "arn:aws:lambda:eu-west-1:111122223333:function:report-generator"
RESIZER_FN = "arn:aws:lambda:eu-west-1:111122223333:function:image-resizer"
ADMIN_ROLE = "arn:aws:iam::111122223333:role/lambda-admin-role"
BASIC_ROLE = "arn:aws:iam::111122223333:role/lambda-basic-role"


def raw():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_graph_edges():
    g = build_graph(load_account(FIXTURE))
    assert g.has_edge(DEV, REPORT_FN) and g[DEV][REPORT_FN]["type"] == "can_update_code"
    assert g.has_edge(DEV, RESIZER_FN)  # developers may update every function in the account
    assert not g.has_edge(ANALYST, REPORT_FN)
    assert g[REPORT_FN][ADMIN_ROLE]["type"] == "runs_as"
    assert g[RESIZER_FN][BASIC_ROLE]["type"] == "runs_as"


def test_scenario_a_finds_exactly_one_path():
    findings = analyze(load_account(FIXTURE))
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "LAMBDA-CODE-UPDATE"
    assert f.severity == "critical"
    assert f.attacker == "dev-ali"
    assert f.path == ["dev-ali", "report-generator", "lambda-admin-role"]
    assert f.evidence["granted_by"] == ["inline:lambda-developer-access"]
    assert f.evidence["role_admin_via"] == ["managed:AdministratorAccess"]
    assert f.evidence["can_invoke_directly"] is False
    assert "dev-ali" in f.story and "lambda-admin-role" in f.story


def test_no_finding_for_non_admin_function_role():
    # image-resizer runs as a non-admin role, so it must not be reported.
    findings = analyze(load_account(FIXTURE))
    assert all("image-resizer" not in f.path for f in findings)


def test_fix_least_privilege_role_removes_path():
    data = raw()
    data["LambdaFunctions"][0]["Role"] = BASIC_ROLE  # report-generator no longer runs as admin
    assert analyze(build_account(data)) == []


def test_fix_remove_update_permission_removes_path():
    data = raw()
    data["GroupDetailList"][0]["GroupPolicyList"] = []  # developers lose lambda:UpdateFunctionCode
    assert analyze(build_account(data)) == []
