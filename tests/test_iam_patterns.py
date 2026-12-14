"""Tests for tricky IAM policy patterns: NotAction, NotResource, iam:*,
wildcard service grants and type-wide resource ARNs such as
arn:aws:iam::*:user/*.

These tests pin down how the parser and the rule engine interpret the patterns
so that dangerous grants are not missed (false negatives) and harmless scoped
grants are not flagged (false positives).
"""
import pytest

from cloudpath.analyze import analyze
from cloudpath.fixes import verify
from cloudpath.parser import build_account

ACCT = "111122223333"
ADMIN_ROLE_ARN = f"arn:aws:iam::{ACCT}:role/admin-role"


def stmt(actions=None, resources=None, **kw):
    s = {"Effect": "Allow", "Resource": resources if resources is not None else "*"}
    if actions is not None:
        s["Action"] = actions
    s.update(kw)
    return s


def account_with(user_statements, role_statements=None, role_trust=None):
    """Minimal get-account-authorization-details shaped export."""
    data = {
        "UserDetailList": [
            {
                "UserName": "worker",
                "Arn": f"arn:aws:iam::{ACCT}:user/worker",
                "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": {"Statement": user_statements}}],
            }
        ],
        "RoleDetailList": [],
        "Policies": [],
    }
    if role_statements is not None:
        data["RoleDetailList"].append(
            {
                "RoleName": "admin-role",
                "Arn": ADMIN_ROLE_ARN,
                "AssumeRolePolicyDocument": {"Statement": role_trust or []},
                "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": {"Statement": role_statements}}],
            }
        )
    return build_account(data)


# --- NotAction -------------------------------------------------------------


def test_not_action_is_not_treated_as_action():
    acc = account_with([stmt(NotAction=["iam:*"])])
    user = acc.users["worker"]
    # NotAction ["iam:*"] allows everything EXCEPT IAM actions.
    assert user.can("s3:GetObject", "*")
    assert not user.can("iam:PutUserPolicy", "*")
    assert not user.can("iam:DeleteUser", "*")


def test_not_action_leaving_iam_open_is_effective_admin():
    # Allow everything except s3:* still includes every IAM escalation action.
    acc = account_with([stmt(NotAction=["s3:*"])])
    assert acc.users["worker"].is_effective_admin


def test_not_action_excluding_iam_is_not_effective_admin():
    acc = account_with([stmt(NotAction=["iam:*"])])
    assert not acc.users["worker"].is_effective_admin


def test_not_action_rule_level_no_false_positive():
    # Everything-but-IAM must not trigger the IAM escalation rules.
    findings = analyze(account_with([stmt(NotAction=["iam:*"])]))
    assert not any(f.rule_id.startswith("IAM-") for f in findings)


def test_not_action_leaving_iam_open_fires_rule():
    acc = account_with([stmt(NotAction=["s3:*"])])
    findings = analyze(acc)
    rule_ids = {f.rule_id for f in findings}
    assert "IAM-PUT-USER-POLICY" in rule_ids


# --- iam:* -----------------------------------------------------------------


def test_iam_star_is_treated_as_broad_grant():
    acc = account_with(
        [stmt(actions=["iam:*", "sts:AssumeRole"])],
        role_statements=[stmt(actions="*", resources="*")],
    )
    user = acc.users["worker"]
    assert user.can("iam:PutUserPolicy", "*")
    assert user.can("iam:AttachRolePolicy", "*")
    findings = analyze(acc)
    rule_ids = {f.rule_id for f in findings}
    # needs="admin_user" specs cannot fire: the iam:* user is the only user and
    # the check looks for a DIFFERENT effective-admin user.
    assert "IAM-PUT-USER-POLICY" in rule_ids
    assert "IAM-ATTACH-USER-POLICY" in rule_ids
    assert "IAM-ATTACH-ROLE-POLICY" in rule_ids  # the admin role satisfies needs="any_role"
    assert "IAM-CREATE-POLICY-VERSION" in rule_ids
    assert "IAM-UPDATE-ASSUME-ROLE-POLICY" in rule_ids  # admin role satisfies needs="admin_role"
    assert "IAM-CREATE-ACCESS-KEY" not in rule_ids
    assert "IAM-UPDATE-LOGIN-PROFILE" not in rule_ids


def test_iam_star_scoped_resource_does_not_fire():
    # iam:* limited to one concrete user ARN is not a "*" grant.
    acc = account_with(
        [stmt(actions="iam:*", resources=f"arn:aws:iam::{ACCT}:user/someone-else")]
    )
    assert not acc.users["worker"].can("iam:PutUserPolicy", "*")
    assert analyze(acc) == []


# --- arn:aws:iam::*:user/* ---------------------------------------------------


def test_type_wide_user_arn_counts_as_any_resource():
    # iam:PutUserPolicy on every user ARN is as dangerous as Resource "*".
    acc = account_with([stmt(actions="iam:PutUserPolicy", resources=f"arn:aws:iam::*:user/*")])
    user = acc.users["worker"]
    assert user.can("iam:PutUserPolicy", "*")
    assert user.can("iam:PutUserPolicy", f"arn:aws:iam::{ACCT}:user/anyone")
    findings = analyze(acc)
    assert [f.rule_id for f in findings] == ["IAM-PUT-USER-POLICY"]


def test_single_user_arn_does_not_fire():
    acc = account_with(
        [stmt(actions="iam:PutUserPolicy", resources=f"arn:aws:iam::{ACCT}:user/bob")]
    )
    assert analyze(acc) == []


def test_wildcard_account_user_arn_fires():
    acc = account_with(
        [stmt(actions="iam:PutUserPolicy", resources="arn:aws:iam::*:user/*")]
    )
    assert [f.rule_id for f in analyze(acc)] == ["IAM-PUT-USER-POLICY"]


# --- NotResource -------------------------------------------------------------


def test_not_resource_allow_still_counts_on_any_resource():
    # Allow on everything except one admin user: worst case for the defender it
    # still covers "any resource", so the rule must fire.
    acc = account_with(
        [stmt(actions="iam:PutUserPolicy", NotResource=[f"arn:aws:iam::{ACCT}:user/admin"])]
    )
    user = acc.users["worker"]
    assert user.can("iam:PutUserPolicy", "*")
    assert user.can("iam:PutUserPolicy", f"arn:aws:iam::{ACCT}:user/bob")
    assert not user.can("iam:PutUserPolicy", f"arn:aws:iam::{ACCT}:user/admin")
    assert [f.rule_id for f in analyze(acc)] == ["IAM-PUT-USER-POLICY"]


# --- verify() over pattern-based findings ------------------------------------


def test_verify_removes_pattern_finding():
    data = {
        "UserDetailList": [
            {
                "UserName": "worker",
                "Arn": f"arn:aws:iam::{ACCT}:user/worker",
                "UserPolicyList": [
                    {
                        "PolicyName": "p",
                        "PolicyDocument": {
                            "Statement": [
                                stmt(actions="iam:PutUserPolicy", resources=f"arn:aws:iam::*:user/*")
                            ]
                        },
                    }
                ],
            }
        ],
        "RoleDetailList": [],
        "Policies": [],
    }
    result = verify(data)
    assert [f.rule_id for f in result["before"]] == ["IAM-PUT-USER-POLICY"]
    assert result["after"] == []
    assert result["score_before"] == 10
    assert result["score_after"] == 0
