"""Regression tests for the trust-hardening fixes (plan item 1).

Each test builds its account by mutating a synthetic fixture in memory, so no extra
fixture files are needed (the API lists every fixtures/scenario_*.json as a sample).
"""
import copy
import json
from pathlib import Path

import pytest

from cloudpath.analyze import analyze
from cloudpath.fixes import verify
from cloudpath.parser import build_account
from cloudpath.rules import RULE_COUNT
from cloudpath.scoring import risk_score_note

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
CODE = "lambda:UpdateFunctionCode"
CONFIG = "lambda:UpdateFunctionConfiguration"


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def scenario_a():
    return load("scenario_a_lambda_privesc.json")


def scenario_c():
    return load("scenario_c_clean.json")


def pairs(findings):
    return {(f.rule_id, f.attacker) for f in findings}


def set_developer_actions(data, actions):
    stmt = data["GroupDetailList"][0]["GroupPolicyList"][0]["PolicyDocument"]["Statement"][0]
    stmt["Action"] = actions


def set_admin_role_policy(data, statement):
    """Replace AdministratorAccess on lambda-admin-role with one inline statement."""
    role = next(r for r in data["RoleDetailList"] if r["RoleName"] == "lambda-admin-role")
    role["AttachedManagedPolicies"] = []
    role["RolePolicyList"] = [
        {"PolicyName": "custom", "PolicyDocument": {"Version": "2012-10-17", "Statement": [statement]}}
    ]


def add_inline(data, user, statement):
    entry = next(u for u in data["UserDetailList"] if u["UserName"] == user)
    entry["UserPolicyList"].append(
        {"PolicyName": "extra", "PolicyDocument": {"Version": "2012-10-17", "Statement": [statement]}}
    )


# 1) lambda:UpdateFunctionConfiguration -------------------------------------------------

def test_config_only_access_is_its_own_finding():
    data = scenario_a()
    set_developer_actions(data, ["lambda:GetFunction", CONFIG])
    findings = analyze(build_account(data))
    assert pairs(findings) == {("LAMBDA-CONFIG-UPDATE", "dev-ali")}
    f = findings[0]
    assert f.severity == "critical"
    assert f.path == ["dev-ali", "report-generator", "lambda-admin-role"]
    assert f.fix["deny_actions"] == [CONFIG]
    assert "layer" in f.story.lower()


def test_code_and_config_access_is_reported_once_and_denies_both():
    findings = analyze(build_account(scenario_a()))
    assert pairs(findings) == {("LAMBDA-CODE-UPDATE", "dev-ali")}
    assert findings[0].fix["deny_actions"] == [CODE, CONFIG]


@pytest.mark.parametrize("actions", [[CONFIG], [CODE], [CODE, CONFIG]])
def test_verify_closes_every_lambda_variant(actions):
    data = scenario_a()
    set_developer_actions(data, ["lambda:GetFunction", *actions])
    result = verify(data)
    assert len(result["before"]) == 1
    assert result["after"] == []
    assert result["score_before"] == 10 and result["score_after"] == 0


def test_code_only_denial_would_not_be_enough():
    """Guardrail for code+config access must also block configuration changes."""
    data = scenario_a()
    f = analyze(build_account(data))[0]
    only_code = copy.deepcopy(data)
    only_code["UserDetailList"][0]["UserPolicyList"].append(
        {
            "PolicyName": "partial",
            "PolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Deny", "Action": [CODE], "Resource": f.fix["resources"]}],
            },
        }
    )
    remaining = analyze(build_account(only_code))
    assert pairs(remaining) == {("LAMBDA-CONFIG-UPDATE", "dev-ali")}


# 2) effective admin: iam:* and NotAction ------------------------------------------------

def test_target_role_with_full_iam_control_is_recognised():
    data = scenario_a()
    set_admin_role_policy(data, {"Effect": "Allow", "Action": "iam:*", "Resource": "*"})
    findings = analyze(build_account(data))
    assert ("LAMBDA-CODE-UPDATE", "dev-ali") in pairs(findings)
    f = next(f for f in findings if f.rule_id == "LAMBDA-CODE-UPDATE")
    assert f.evidence["role_admin_via"] == ["inline:custom"]
    assert "IAM üzərində tam səlahiyyət" in f.story


def test_target_role_with_notaction_admin_is_recognised():
    data = scenario_a()
    set_admin_role_policy(data, {"Effect": "Allow", "NotAction": ["sts:*"], "Resource": "*"})
    assert ("LAMBDA-CODE-UPDATE", "dev-ali") in pairs(analyze(build_account(data)))


def test_notaction_that_excludes_iam_is_not_admin():
    data = scenario_a()
    set_admin_role_policy(data, {"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"})
    findings = analyze(build_account(data))
    assert not any(f.rule_id.startswith("LAMBDA") for f in findings)


def test_single_iam_permission_does_not_make_a_role_admin():
    data = scenario_a()
    set_admin_role_policy(data, {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"})
    findings = analyze(build_account(data))
    assert not any(f.rule_id.startswith("LAMBDA") for f in findings)


def test_conditioned_iam_star_is_not_admin():
    data = scenario_a()
    set_admin_role_policy(
        data,
        {"Effect": "Allow", "Action": "iam:*", "Resource": "*", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}},
    )
    findings = analyze(build_account(data))
    assert not any(f.rule_id.startswith("LAMBDA") for f in findings)


# 3) resource patterns ------------------------------------------------------------------

@pytest.mark.parametrize(
    "resource",
    ["*", "arn:aws:iam::*:user/*", "arn:aws:iam::111122223333:user/*"],
)
def test_type_wide_arn_counts_as_any_resource(resource):
    data = scenario_c()
    add_inline(data, "ro-aysel", {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": resource})
    assert pairs(analyze(build_account(data))) == {("IAM-PUT-USER-POLICY", "ro-aysel")}


@pytest.mark.parametrize(
    "resource",
    [
        "arn:aws:iam::111122223333:user/sandbox-only",
        "arn:aws:iam::111122223333:user/sandbox-*",
        "arn:aws:iam::999999999999:role/*",  # wrong account and wrong type
        "arn:aws:iam::999999999999:user/*",  # right type, other account
        "arn:aws:iam::111122223333:role/*",  # right account, wrong type for a user action
    ],
)
def test_narrow_arn_does_not_count_as_any_resource(resource):
    data = scenario_c()
    add_inline(data, "ro-aysel", {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": resource})
    assert analyze(build_account(data)) == []


def test_type_wide_arn_finding_is_closed_by_verify():
    data = scenario_c()
    add_inline(data, "ro-aysel", {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "arn:aws:iam::*:user/*"})
    result = verify(data)
    assert result["score_before"] == 10
    assert result["after"] == [] and result["score_after"] == 0


def test_type_wide_arn_on_access_key_rule():
    data = scenario_c()
    add_inline(data, "ro-aysel", {"Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": "arn:aws:iam::*:user/*"})
    findings = analyze(build_account(data))
    assert pairs(findings) == {("IAM-CREATE-ACCESS-KEY", "ro-aysel")}  # admin-root exists
    assert findings[0].severity == "high"


# 4) warning on the fix and score explanation ---------------------------------------------

@pytest.mark.parametrize("name", ["scenario_a_lambda_privesc.json", "scenario_b_iam_permissions.json"])
def test_every_recommendation_warns_about_ci_deploy(name):
    findings = analyze(build_account(load(name)))
    assert findings
    for f in findings:
        assert "CI/deploy" in f.recommendation, f.rule_id


def test_risk_score_note_says_zero_is_not_safe():
    note = risk_score_note(RULE_COUNT)
    assert f"{RULE_COUNT} qaydaya" in note
    assert "təhlükəsiz olduğu demək deyil" in note


def test_role_wide_arn_counts_for_role_actions():
    data = scenario_c()
    add_inline(
        data,
        "ro-aysel",
        {"Effect": "Allow", "Action": ["iam:AttachRolePolicy", "sts:AssumeRole"], "Resource": "arn:aws:iam::*:role/*"},
    )
    assert pairs(analyze(build_account(data))) == {("IAM-ATTACH-ROLE-POLICY", "ro-aysel")}
