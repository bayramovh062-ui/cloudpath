from pathlib import Path

from cloudpath.parser import load_account

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
FN_ARN = "arn:aws:lambda:eu-west-1:111122223333:function:report-generator"


def account_a():
    return load_account(FIXTURES / "scenario_a_lambda_privesc.json")


def test_counts():
    acc = account_a()
    assert set(acc.users) == {"dev-ali", "analyst-leyla"}
    assert set(acc.roles) == {"lambda-admin-role", "lambda-basic-role"}
    assert len(acc.functions) == 2
    assert acc.warnings == []


def test_admin_flags():
    acc = account_a()
    assert acc.roles["lambda-admin-role"].is_admin
    assert not acc.roles["lambda-basic-role"].is_admin
    assert not acc.users["dev-ali"].is_admin


def test_developer_can_update_lambda_code_via_group():
    dev = account_a().users["dev-ali"]
    assert dev.can("lambda:UpdateFunctionCode", FN_ARN)
    assert dev.can("lambda:ListFunctions")  # from ReadOnlyAccess


def test_developer_cannot_do_other_things():
    dev = account_a().users["dev-ali"]
    assert not dev.can("iam:CreateUser")
    assert not dev.can("iam:PutUserPolicy")


def test_analyst_is_read_only():
    analyst = account_a().users["analyst-leyla"]
    assert not analyst.can("lambda:UpdateFunctionCode", FN_ARN)


def test_function_role_mapping():
    acc = account_a()
    fn = next(f for f in acc.functions if f.name == "report-generator")
    assert acc.principal_by_arn(fn.role_arn).name == "lambda-admin-role"


def test_trust_policy_parsed():
    role = account_a().roles["lambda-admin-role"]
    assert role.trusted == ["lambda.amazonaws.com"]
