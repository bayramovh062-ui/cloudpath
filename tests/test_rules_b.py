import json
from pathlib import Path

from cloudpath.analyze import analyze
from cloudpath.fixes import apply_fixes, fix_policy, verify
from cloudpath.parser import build_account, load_account

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def raw(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def pairs(findings):
    return {(f.rule_id, f.attacker) for f in findings}


def test_scenario_b_findings():
    findings = analyze(load_account(FIXTURES / "scenario_b_iam_permissions.json"))
    assert pairs(findings) == {
        ("PASSROLE-LAMBDA", "dev-kamran"),
        ("IAM-PUT-USER-POLICY", "dev-nigar"),
        ("IAM-CREATE-ACCESS-KEY", "ops-farid"),
    }


def test_scoped_permissions_are_not_reported():
    findings = analyze(load_account(FIXTURES / "scenario_b_iam_permissions.json"))
    assert "scoped-sevinc" not in {f.attacker for f in findings}  # resource-scoped
    assert "admin-root" not in {f.attacker for f in findings}  # already admin


def test_passrole_path_names_the_admin_role():
    findings = analyze(load_account(FIXTURES / "scenario_b_iam_permissions.json"))
    f = next(f for f in findings if f.rule_id == "PASSROLE-LAMBDA")
    assert f.path == ["dev-kamran", "iam:PassRole + Lambda", "lambda-admin-exec"]
    assert f.fix["resources"] == ["arn:aws:iam::111122223333:role/lambda-admin-exec"]


def test_scenario_c_is_clean():
    assert analyze(load_account(FIXTURES / "scenario_c_clean.json")) == []


def test_verify_scenario_b_removes_all_paths():
    result = verify(raw("scenario_b_iam_permissions.json"))
    assert result["score_before"] == 25  # 2 critical (10) + 1 high (5)
    assert result["after"] == []
    assert result["score_after"] == 0


def test_verify_scenario_a_removes_the_path():
    result = verify(raw("scenario_a_lambda_privesc.json"))
    assert len(result["before"]) == 1
    assert result["score_before"] == 10
    assert result["after"] == []


def test_apply_fixes_does_not_modify_the_input():
    data = raw("scenario_b_iam_permissions.json")
    snapshot = json.dumps(data, sort_keys=True)
    apply_fixes(data, analyze(build_account(data)))
    assert json.dumps(data, sort_keys=True) == snapshot


def test_fix_policy_is_an_explicit_deny():
    findings = analyze(load_account(FIXTURES / "scenario_b_iam_permissions.json"))
    f = next(f for f in findings if f.rule_id == "IAM-PUT-USER-POLICY")
    doc = fix_policy(f)
    assert doc["Statement"] == [
        {"Effect": "Deny", "Action": ["iam:PutUserPolicy"], "Resource": ["*"]}
    ]
