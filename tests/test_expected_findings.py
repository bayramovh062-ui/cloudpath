"""Phase E: expected findings live in fixture `_meta`, not in api.py."""
import json
from pathlib import Path

import api
from api import _expected_count, app
from fastapi.testclient import TestClient

client = TestClient(app)
FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def test_central_expected_findings_dict_is_gone():
    assert not hasattr(api, "EXPECTED_FINDINGS")


def test_every_scenario_fixture_declares_expected_findings():
    scenarios = sorted(FIXTURES.glob("scenario_*.json"))
    assert scenarios, "no scenario fixtures found"
    for path in scenarios:
        meta = json.loads(path.read_text(encoding="utf-8")).get("_meta", {})
        assert "expected_findings" in meta, f"{path.name} lacks _meta.expected_findings"
        value = meta["expected_findings"]
        assert isinstance(value, (int, list)) and not isinstance(value, bool), path.name
        if isinstance(value, list):
            assert all(isinstance(e, str) and e.strip() for e in value), path.name


def test_expected_count_accepts_list_and_int():
    assert _expected_count({"expected_findings": ["a: X", "b: Y"]}) == 2
    assert _expected_count({"expected_findings": []}) == 0
    assert _expected_count({"expected_findings": 3}) == 3
    assert _expected_count({"expected_findings": 0}) == 0


def test_expected_count_fails_safe_on_missing_or_malformed():
    assert _expected_count({}) is None
    assert _expected_count({"expected_findings": None}) is None
    assert _expected_count({"expected_findings": "3"}) is None
    assert _expected_count({"expected_findings": True}) is None
    assert _expected_count({"expected_findings": -1}) is None
    assert _expected_count({"expected_findings": {"a": 1}}) is None


def test_results_reads_expectations_from_fixture_metadata():
    rows = {r["id"]: r for r in client.get("/results").json()["scenarios"]}
    assert set(rows) == {
        "scenario_a_lambda_privesc",
        "scenario_b_iam_permissions",
        "scenario_c_clean",
        "scenario_d_assume_chain",
        "scenario_e_assume_no_permission",
        "scenario_f_passrole_ec2",
        "scenario_g_passrole_ec2_no_trust",
        "scenario_h_cloudtrail_evasion",
        "scenario_i_cloudtrail_denied",
        "scenario_j_lambda_env_secrets",
        "scenario_k_lambda_env_clean",
        "scenario_l_s3_public",
        "scenario_n_imdsv1",
        "scenario_o_imdsv1_required",
        "scenario_p_passrole_ec2_scoped",
        "scenario_q_passrole_ec2_partial",
    }
    # Same numbers the old hard-coded table produced.
    assert rows["scenario_a_lambda_privesc"]["paths"] == 1
    assert rows["scenario_b_iam_permissions"]["paths"] == 3
    assert rows["scenario_c_clean"]["paths"] == 0
    assert rows["scenario_d_assume_chain"]["paths"] == 2
    assert rows["scenario_e_assume_no_permission"]["paths"] == 1
    assert rows["scenario_f_passrole_ec2"]["paths"] == 1
    assert rows["scenario_h_cloudtrail_evasion"]["paths"] == 2
    assert rows["scenario_j_lambda_env_secrets"]["paths"] == 1
    assert rows["scenario_l_s3_public"]["paths"] == 2
    assert rows["scenario_n_imdsv1"]["paths"] == 1
    assert all(r["false_positives"] == 0 and r["missed"] == 0 for r in rows.values())


def test_metadata_does_not_change_analysis_results():
    """Fixture metadata is reference data: stripping it must not alter findings."""
    raw = json.loads(
        (FIXTURES / "scenario_d_assume_chain.json").read_text(encoding="utf-8")
    )
    stripped = {k: v for k, v in raw.items() if k != "_meta"}
    with_meta = client.post("/analyze", json=raw).json()
    without_meta = client.post("/analyze", json=stripped).json()
    assert with_meta["summary"] == without_meta["summary"]
    assert [f["rule_id"] for f in with_meta["findings"]] == [
        f["rule_id"] for f in without_meta["findings"]
    ]
