"""Phase F: PASSROLE-EC2, CLOUDTRAIL-EVASION, LAMBDA-ENV-SECRETS,
S3-PUBLIC-BUCKET and EC2-IMDSV1 rules, plus manual-remediation guarantees."""
import json
from pathlib import Path

import pytest

from cloudpath.parser import build_account
from cloudpath.rules import RULE_COUNT
from cloudpath.rules.assume_chain import run as run_assume_chains
from cloudpath.rules.base import Finding
from cloudpath.viewmodel import analyze_raw, verify_raw

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def analyze(name):
    return analyze_raw(load(name))


# ---------- PASSROLE-EC2 ----------

def test_passrole_ec2_positive():
    data = analyze("scenario_f_passrole_ec2.json")
    assert data["summary"]["findings"] == 1
    f = data["findings"][0]
    assert f["rule_id"] == "PASSROLE-EC2"
    assert f["severity"] == "critical"
    assert f["attacker"] == "deploy-ci"
    assert "ec2-admin-role" in f["evidence"]["role_arns"][0]
    assert f["replay"], "replay steps must exist"
    assert f["policy"]["Statement"][0]["Effect"] == "Deny"


def test_passrole_ec2_verify_closes_path():
    raw = load("scenario_f_passrole_ec2.json")
    result = verify_raw(raw)
    assert result["score_before"] == 10
    assert result["score_after"] == 0
    assert result["after"]["summary"]["findings"] == 0
    assert result["paths_removed"] == 1
    assert len(result["guardrails"]) == 1


def test_passrole_ec2_negative_without_ec2_trust():
    data = analyze("scenario_g_passrole_ec2_no_trust.json")
    assert data["summary"]["findings"] == 0
    assert not any(f["rule_id"] == "PASSROLE-EC2" for f in data["findings"])


def test_passrole_ec2_silent_when_role_not_admin():
    """A PassRole+RunInstances grant on a non-privileged EC2-trusted role is not a finding."""
    raw = load("scenario_f_passrole_ec2.json")
    # Point the user's PassRole at the basic (non-admin) role instead.
    for u in raw["UserDetailList"]:
        for pol in u["UserPolicyList"]:
            for st in pol["PolicyDocument"]["Statement"]:
                if st.get("Action") == "iam:PassRole":
                    st["Resource"] = "arn:aws:iam::111122223333:role/ec2-basic-role"
    data = analyze_raw(raw)
    assert not any(f["rule_id"] == "PASSROLE-EC2" for f in data["findings"])


def test_passrole_ec2_scoped_resource_grant():
    """RunInstances scoped to the per-type ARNs a launch needs still counts."""
    data = analyze("scenario_p_passrole_ec2_scoped.json")
    assert data["summary"]["findings"] == 1
    f = data["findings"][0]
    assert f["rule_id"] == "PASSROLE-EC2"
    assert f["attacker"] == "deploy-scoped"
    assert "scoped-admin-role" in f["evidence"]["role_arns"][0]
    assert f["replay"]


def test_passrole_ec2_partial_resource_grant_is_silent():
    """A grant missing launch resource types cannot actually launch: no finding."""
    data = analyze("scenario_q_passrole_ec2_partial.json")
    assert data["summary"]["findings"] == 0
    assert not any(f["rule_id"] == "PASSROLE-EC2" for f in data["findings"])


def test_passrole_ec2_rejects_wrong_account_and_instance_arns():
    """RunInstances on another account's ARNs or on specific instances only
    does not satisfy the launch check."""
    from cloudpath.rules.passrole_ec2 import _LAUNCH_TYPES, _pattern_covers_type

    acct = "111122223333"
    # other account -> no
    assert not _pattern_covers_type(
        "arn:aws:ec2:*:999999999999:instance/*", "instance", acct
    )
    # specific instance, not a launchable type pattern -> no
    assert not _pattern_covers_type(
        "arn:aws:ec2:*:111122223333:instance/i-0abc123", "instance", acct
    )
    # own account, type wildcard -> yes
    assert _pattern_covers_type(
        "arn:aws:ec2:eu-west-1:111122223333:instance/*", "instance", acct
    )
    # bare wildcard -> yes
    assert _pattern_covers_type("*", "instance", acct)
    assert len(_LAUNCH_TYPES) == 6


def test_ec2_service_trust_is_not_user_assumable():
    """A role trusting ec2.amazonaws.com must not be assumable by IAM users."""
    account = build_account(load("scenario_f_passrole_ec2.json"))
    role = account.roles["ec2-admin-role"]
    user = account.users["deploy-ci"]
    assert "ec2.amazonaws.com" in role.trusted
    assert account.can_assume(user, role) is None
    assert account.trust_mode(user, role) is None


# ---------- CLOUDTRAIL-EVASION ----------

def test_cloudtrail_evasion_detects_both_actions():
    data = analyze("scenario_h_cloudtrail_evasion.json")
    findings = [f for f in data["findings"] if f["rule_id"] == "CLOUDTRAIL-EVASION"]
    assert len(findings) == 2
    by_attacker = {f["attacker"]: f for f in findings}
    assert by_attacker["watch-user"]["evidence"]["actions"] == ["cloudtrail:StopLogging"]
    assert by_attacker["audit-user"]["evidence"]["actions"] == ["cloudtrail:DeleteTrail"]
    assert all(f["reaches_admin"] is False for f in findings)
    assert all("admin" not in f["title"].lower() for f in findings)


def test_cloudtrail_evasion_verify_closes():
    raw = load("scenario_h_cloudtrail_evasion.json")
    result = verify_raw(raw)
    assert result["score_before"] == 10
    assert result["score_after"] == 0
    assert result["after"]["summary"]["findings"] == 0
    assert len(result["guardrails"]) == 2


def test_cloudtrail_evasion_negative_denied():
    data = analyze("scenario_i_cloudtrail_denied.json")
    assert data["summary"]["findings"] == 0


def test_cloudtrail_evasion_absent_is_silent():
    data = analyze("scenario_c_clean.json")
    assert not any(f["rule_id"] == "CLOUDTRAIL-EVASION" for f in data["findings"])


def test_cloudtrail_finding_is_not_an_escalator_for_chains():
    """A CloudTrail finding must not make its principal an assume-chain escalator."""
    account = build_account(load("scenario_h_cloudtrail_evasion.json"))
    from cloudpath.analyze import analyze as run_analyze
    from cloudpath.graph import build_graph

    graph = build_graph(account)
    prior = [f for f in run_analyze(account) if f.rule_id != "ASSUME-ROLE-CHAIN"]
    chains = run_assume_chains(account, graph, prior)
    assert chains == []


# ---------- LAMBDA-ENV-SECRETS ----------

def test_lambda_env_secrets_positive():
    data = analyze("scenario_j_lambda_env_secrets.json")
    findings = [f for f in data["findings"] if f["rule_id"] == "LAMBDA-ENV-SECRETS"]
    assert len(findings) == 1
    f = findings[0]
    assert f["manual_remediation"] is True
    assert f["policy"] is None
    assert sorted(f["evidence"]["variables"]) == ["DB_PASSWORD", "PAYMENT_API_TOKEN"]
    assert f["reaches_admin"] is False


def test_lambda_env_secrets_values_never_exposed():
    raw = load("scenario_j_lambda_env_secrets.json")
    dummy_values = [
        v for fn in raw["LambdaFunctions"]
        for v in fn["Environment"]["Variables"].values()
        if v.startswith("DUMMY")
    ]
    assert dummy_values, "fixture must contain dummy secret values"
    blob = json.dumps(analyze_raw(raw), ensure_ascii=False)
    for value in dummy_values:
        assert value not in blob
    # The parser model must not carry values either.
    account = build_account(raw)
    assert all(
        "DUMMY" not in str(vars_) for fn in account.functions for vars_ in [fn.env_vars]
    )


def test_lambda_env_secrets_negative_clean_names():
    data = analyze("scenario_k_lambda_env_clean.json")
    assert data["summary"]["findings"] == 0


def test_lambda_env_secrets_silent_without_environment():
    raw = load("scenario_k_lambda_env_clean.json")
    for fn in raw["LambdaFunctions"]:
        fn.pop("Environment", None)
    data = analyze_raw(raw)
    assert not any(f["rule_id"] == "LAMBDA-ENV-SECRETS" for f in data["findings"])


# ---------- S3-PUBLIC-BUCKET ----------

def test_s3_public_positive_both_signals():
    data = analyze("scenario_l_s3_public.json")
    findings = [f for f in data["findings"] if f["rule_id"] == "S3-PUBLIC-BUCKET"]
    assert len(findings) == 2
    by_bucket = {f["evidence"]["bucket"]: f for f in findings}
    assert "public-assets" in by_bucket
    assert "open-logs" in by_bucket
    assert "private-data" not in by_bucket
    pab_reasons = by_bucket["public-assets"]["evidence"]["reasons"][0]
    assert "Public Access Block" in pab_reasons
    policy_reasons = by_bucket["open-logs"]["evidence"]["reasons"][0]
    assert "ictimai" in policy_reasons
    assert all(f["manual_remediation"] is True and f["policy"] is None for f in findings)


def test_s3_public_missing_buckets_data_is_silent():
    """scenario_c_clean has no `Buckets` key at all -> the rule must stay silent."""
    data = analyze("scenario_c_clean.json")
    assert not any(f["rule_id"] == "S3-PUBLIC-BUCKET" for f in data["findings"])


def test_s3_public_incomplete_bucket_data_is_silent():
    """A bucket entry with neither PAB nor Policy must not be guessed public."""
    raw = load("scenario_l_s3_public.json")
    raw["Buckets"] = [{"Name": "mystery-bucket", "CreationDate": "2024-01-01T00:00:00+00:00"}]
    data = analyze_raw(raw)
    assert not any(f["rule_id"] == "S3-PUBLIC-BUCKET" for f in data["findings"])


# ---------- EC2-IMDSV1 ----------

def test_imdsv1_positive_only_optional():
    data = analyze("scenario_n_imdsv1.json")
    findings = [f for f in data["findings"] if f["rule_id"] == "EC2-IMDSV1"]
    assert len(findings) == 1
    f = findings[0]
    assert f["evidence"]["instance_id"] == "i-0aaa111"
    assert f["evidence"]["http_tokens"] == "optional"
    assert f["manual_remediation"] is True
    assert f["reaches_admin"] is False


def test_imdsv1_negative_required_and_missing():
    data = analyze("scenario_o_imdsv1_required.json")
    assert data["summary"]["findings"] == 0
    # And inside the positive fixture the required/missing instances stay silent.
    data_n = analyze("scenario_n_imdsv1.json")
    ids = {f["evidence"]["instance_id"] for f in data_n["findings"] if f["rule_id"] == "EC2-IMDSV1"}
    assert ids == {"i-0aaa111"}


# ---------- Manual remediation architecture ----------

def test_manual_findings_never_get_guardrails_or_close():
    for name in (
        "scenario_j_lambda_env_secrets.json",
        "scenario_l_s3_public.json",
        "scenario_n_imdsv1.json",
    ):
        raw = load(name)
        result = verify_raw(raw)
        manual_ids = {"LAMBDA-ENV-SECRETS", "S3-PUBLIC-BUCKET", "EC2-IMDSV1"}
        manual = [f for f in result["before"]["findings"] if f["rule_id"] in manual_ids]
        assert manual, name
        assert all(not f["fix"] for f in manual), name
        # verify() cannot close them: they are still there afterwards.
        after_keys = {(f["rule_id"], f["attacker"]) for f in result["after"]["findings"]}
        for f in manual:
            assert (f["rule_id"], f["attacker"]) in after_keys, name
        assert result["score_after"] == result["score_before"], name
        assert result["guardrails"] == [], name


def test_automatic_remediation_still_works():
    result = verify_raw(load("scenario_b_iam_permissions.json"))
    assert result["score_before"] == 25
    assert result["score_after"] == 0
    assert len(result["guardrails"]) == 3


def test_mixed_fixture_keeps_manual_open_while_auto_closes():
    """A fixture with one automatic and one manual finding: only the automatic
    path is closed; the manual finding and its score contribution remain."""
    raw = load("scenario_f_passrole_ec2.json")
    raw["Buckets"] = [
        {
            "Name": "leaky-bucket",
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
        }
    ]
    result = verify_raw(raw)
    assert result["score_before"] == 15  # PASSROLE-EC2 (10) + S3-PUBLIC-BUCKET (5)
    assert result["score_after"] == 5    # only the manual finding remains
    after_rules = [f["rule_id"] for f in result["after"]["findings"]]
    assert after_rules == ["S3-PUBLIC-BUCKET"]
    assert len(result["guardrails"]) == 1


# ---------- Registration ----------

def test_rule_count_includes_new_rules():
    assert RULE_COUNT == 16


def test_new_rule_ids_registered_once():
    from cloudpath.rules import RULES
    from cloudpath.rules import permission_rules

    new_ids = {
        "PASSROLE-EC2", "CLOUDTRAIL-EVASION", "LAMBDA-ENV-SECRETS",
        "S3-PUBLIC-BUCKET", "EC2-IMDSV1",
    }
    spec_ids = {s.rule_id for s in permission_rules.SPECS}
    assert not (new_ids & spec_ids)
    assert len(RULES) == 9
