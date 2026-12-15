"""Tests for the ASSUME-ROLE-CHAIN rule (multi-step sts:AssumeRole escalation).

Positive path: deploy-user --sts:AssumeRole--> deploy-role --lambda update-->
report-generator --runs_as--> lambda-admin-role (AdministratorAccess).

The rule must require BOTH sides: the role's trust policy must name the caller
AND the caller's own policies must allow sts:AssumeRole on that role.
"""
import json
from pathlib import Path

from cloudpath.analyze import analyze
from cloudpath.fixes import verify
from cloudpath.parser import build_account, load_account

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
DEPLOY_USER = "arn:aws:iam::111122223333:user/deploy-user"
DEPLOY_ROLE = "arn:aws:iam::111122223333:role/deploy-role"
FN = "arn:aws:lambda:eu-west-1:111122223333:function:report-generator"
ADMIN_ROLE = "arn:aws:iam::111122223333:role/lambda-admin-role"


def raw(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_positive_scenario_exactly_two_findings():
    findings = analyze(load_account(FIXTURES / "scenario_d_assume_chain.json"))
    assert len(findings) == 2
    by_rule = {f.rule_id: f for f in findings}
    assert set(by_rule) == {"LAMBDA-CODE-UPDATE", "ASSUME-ROLE-CHAIN"}

    chain = by_rule["ASSUME-ROLE-CHAIN"]
    assert chain.attacker == "deploy-user"
    assert chain.severity == "critical"
    assert chain.fix == {
        "kind": "user",
        "name": "deploy-user",
        "deny_actions": ["sts:AssumeRole"],
        "resources": [DEPLOY_ROLE],
    }


def test_chain_evidence_preserves_real_hops():
    findings = analyze(load_account(FIXTURES / "scenario_d_assume_chain.json"))
    chain = next(f for f in findings if f.rule_id == "ASSUME-ROLE-CHAIN")
    hops = chain.evidence["hops"]
    assert [(h["type"], h["source"], h["target"]) for h in hops] == [
        ("can_assume", DEPLOY_USER, DEPLOY_ROLE),
        ("can_update_code", DEPLOY_ROLE, FN),
        ("runs_as", FN, ADMIN_ROLE),
        ("is_admin", ADMIN_ROLE, "outcome:admin"),
    ]
    # No fabricated shortcut: the Lambda function is a real intermediate step.
    assert any(h["source"] == FN or h["target"] == FN for h in hops)
    assert chain.evidence["first_assume"] == {
        "from": DEPLOY_USER, "to": DEPLOY_ROLE, "trust": "account",
    }


def test_trust_policy_alone_is_not_enough():
    # scenario_e: account-wide trust on deploy-role, but deploy-user has no
    # sts:AssumeRole permission -> no chain finding.
    findings = analyze(load_account(FIXTURES / "scenario_e_assume_no_permission.json"))
    assert [f.rule_id for f in findings] == ["LAMBDA-CODE-UPDATE"]
    assert not any(f.rule_id == "ASSUME-ROLE-CHAIN" for f in findings)


def test_missing_trust_relationship_no_chain():
    # deploy-role trusts only the Lambda service -> deploy-user cannot assume it
    # even though it holds sts:AssumeRole on the role ARN.
    data = raw("scenario_d_assume_chain.json")
    for st in data["RoleDetailList"][0]["AssumeRolePolicyDocument"]["Statement"]:
        st["Principal"] = {"Service": "lambda.amazonaws.com"}
    findings = analyze(build_account(data))
    assert [f.rule_id for f in findings] == ["LAMBDA-CODE-UPDATE"]


def test_explicit_deny_blocks_assumption():
    # An unconditional Deny on sts:AssumeRole overrides the Allow.
    data = raw("scenario_d_assume_chain.json")
    data["UserDetailList"][0]["UserPolicyList"][0]["PolicyDocument"]["Statement"].append(
        {"Effect": "Deny", "Action": "sts:AssumeRole", "Resource": DEPLOY_ROLE}
    )
    findings = analyze(build_account(data))
    assert [f.rule_id for f in findings] == ["LAMBDA-CODE-UPDATE"]


def test_assume_permission_on_wrong_resource_no_chain():
    # sts:AssumeRole allowed only on a different role does not open deploy-role.
    data = raw("scenario_d_assume_chain.json")
    stmt = data["UserDetailList"][0]["UserPolicyList"][0]["PolicyDocument"]["Statement"][0]
    stmt["Resource"] = "arn:aws:iam::111122223333:role/some-other-role"
    findings = analyze(build_account(data))
    assert [f.rule_id for f in findings] == ["LAMBDA-CODE-UPDATE"]


def test_verify_blocks_the_real_path():
    result = verify(raw("scenario_d_assume_chain.json"))
    assert {f.rule_id for f in result["before"]} == {"LAMBDA-CODE-UPDATE", "ASSUME-ROLE-CHAIN"}
    assert result["score_before"] == 18
    assert result["after"] == []
    assert result["score_after"] == 0
    # The guardrail must be a real Deny on sts:AssumeRole for deploy-user,
    # present in the fixed export (not just removed from the findings list).
    user = next(u for u in result["fixed_raw"]["UserDetailList"] if u["UserName"] == "deploy-user")
    doc = user["UserPolicyList"][-1]["PolicyDocument"]
    assert doc["Statement"][0]["Effect"] == "Deny"
    assert doc["Statement"][0]["Action"] == ["sts:AssumeRole"]
    assert doc["Statement"][0]["Resource"] == [DEPLOY_ROLE]


def test_clean_scenarios_have_no_chain_findings():
    for name in ("scenario_a_lambda_privesc.json", "scenario_b_iam_permissions.json",
                 "scenario_c_clean.json", "scenario_e_assume_no_permission.json"):
        findings = analyze(load_account(FIXTURES / name))
        assert not any(f.rule_id == "ASSUME-ROLE-CHAIN" for f in findings), name
